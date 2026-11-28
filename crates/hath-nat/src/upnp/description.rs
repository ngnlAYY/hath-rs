//! 设备描述：路由器用一份 XML 说明自己有哪些服务，从里面找出管端口映射的。

use std::net::SocketAddrV4;

use super::http;
use super::xml;

/// 管端口映射的服务是这两种之一，拨号上网的路由器是后一种；后面跟着版本号。
const KINDS: [&str; 2] = [
    "urn:schemas-upnp-org:service:WANIPConnection:",
    "urn:schemas-upnp-org:service:WANPPPConnection:",
];

/// 一个管端口映射的服务，和调用它要用的地址。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    /// 服务类型，调用时要原样报上。
    pub(crate) kind: String,
    pub(crate) host: SocketAddrV4,
    pub(crate) path: String,
}

/// 设备描述里管端口映射的服务。host 和 path 是这份描述自己的地址：相对的控制地址以它为准，
/// 指到别的机器上去的不要。
pub(crate) fn endpoints(description: &str, host: SocketAddrV4, path: &str) -> Vec<Endpoint> {
    // 老设备用 URLBase 另外指定相对地址的起点
    let (base_host, base_path) =
        xml::text(description, "URLBase").and_then(http::split_url).unwrap_or((host, path));
    xml::elements(description, "service")
        .filter_map(|service| {
            let kind = xml::text(service, "serviceType").filter(|kind| maps_ports(kind))?;
            let control = xml::unescape(xml::text(service, "controlURL")?);
            let (control_host, control_path) = locate(&control, base_host, base_path)?;
            (control_host.ip() == host.ip()).then(|| Endpoint {
                kind: kind.to_owned(),
                host: control_host,
                path: control_path,
            })
        })
        .collect()
}

/// 这种服务管不管端口映射。
fn maps_ports(kind: &str) -> bool {
    KINDS
        .iter()
        .filter_map(|known| kind.strip_prefix(known))
        .any(|version| !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()))
}

/// 把控制地址补全。它可以是完整的地址、从根算起的路径、或者相对于 base_path 的路径。
fn locate(
    control: &str,
    base_host: SocketAddrV4,
    base_path: &str,
) -> Option<(SocketAddrV4, String)> {
    let url = if control.is_empty() {
        return None;
    } else if control.contains("://") {
        control.to_owned()
    } else if control.starts_with('/') {
        format!("http://{base_host}{control}")
    } else {
        let directory = &base_path[..=base_path.rfind('/')?];
        format!("http://{base_host}{directory}{control}")
    };
    let (host, path) = http::split_url(&url)?;
    Some((host, path.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const ROUTER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 5000);

    fn service(kind: &str, control: &str) -> String {
        format!(
            "<service><serviceType>{kind}</serviceType><serviceId>urn:upnp-org:serviceId:x</serviceId>\
             <controlURL>{control}</controlURL><eventSubURL>/evt</eventSubURL></service>"
        )
    }

    fn found(description: &str) -> Vec<(String, String, String)> {
        endpoints(description, ROUTER, "/desc/root.xml")
            .into_iter()
            .map(|endpoint| (endpoint.kind, endpoint.host.to_string(), endpoint.path))
            .collect()
    }

    #[test]
    fn only_the_services_that_map_ports_are_kept() {
        let description = format!(
            "<root><device><serviceList>{}</serviceList><deviceList><device><serviceList>{}{}{}</serviceList></device></deviceList></device></root>",
            service("urn:schemas-upnp-org:service:Layer3Forwarding:1", "/ctl/L3F"),
            service("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/ctl/CmnIfCfg"),
            service("urn:schemas-upnp-org:service:WANIPConnection:2", "/ctl/IPConn"),
            service("urn:schemas-upnp-org:service:WANPPPConnection:1", "/ctl/PPPConn"),
        );
        assert_eq!(
            found(&description),
            [
                (
                    "urn:schemas-upnp-org:service:WANIPConnection:2".to_owned(),
                    "192.168.1.1:5000".to_owned(),
                    "/ctl/IPConn".to_owned()
                ),
                (
                    "urn:schemas-upnp-org:service:WANPPPConnection:1".to_owned(),
                    "192.168.1.1:5000".to_owned(),
                    "/ctl/PPPConn".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn control_addresses_are_completed() {
        let kind = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let at = |control: &str, base: &str| {
            found(&format!("<root>{base}{}</root>", service(kind, control)))
                .pop()
                .map(|(_, host, path)| format!("{host}{path}"))
        };
        assert_eq!(at("/ctl?a=1&amp;b=2", "").as_deref(), Some("192.168.1.1:5000/ctl?a=1&b=2"));
        assert_eq!(at("ctl/IPConn", "").as_deref(), Some("192.168.1.1:5000/desc/ctl/IPConn"));
        assert_eq!(
            at("http://192.168.1.1:49152/ctl", "").as_deref(),
            Some("192.168.1.1:49152/ctl")
        );
        let base = "<URLBase>http://192.168.1.1:49152/upnp/</URLBase>";
        assert_eq!(at("/ctl", base).as_deref(), Some("192.168.1.1:49152/ctl"));
        assert_eq!(at("ctl", base).as_deref(), Some("192.168.1.1:49152/upnp/ctl"));
    }

    #[test]
    fn what_cannot_be_called_safely_is_left_out() {
        let kind = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let refused = [
            // 别的机器、别的协议、空的、带空白的
            service(kind, "http://192.168.1.2:5000/ctl"),
            service(kind, "https://192.168.1.1/ctl"),
            service(kind, ""),
            service(kind, "/ctl here"),
            // 服务类型要写进请求头里，版本号之外不许有别的
            service("urn:schemas-upnp-org:service:WANIPConnection:1\"x", "/ctl"),
            service("urn:schemas-upnp-org:service:WANIPConnection:", "/ctl"),
        ];
        for service in refused {
            assert_eq!(found(&format!("<root>{service}</root>")), [], "{service}");
        }
        let elsewhere =
            format!("<root><URLBase>http://10.0.0.1/</URLBase>{}</root>", service(kind, "/ctl"));
        assert_eq!(found(&elsewhere), []);
    }
}
