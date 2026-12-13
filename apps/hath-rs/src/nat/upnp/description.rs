//! UPnP 设备描述 XML 解析：提取标签文本、还原实体并定位端口映射控制端点。

use std::iter;
use std::net::SocketAddrV4;

use super::http;

const KINDS: [&str; 2] = [
    "urn:schemas-upnp-org:service:WANIPConnection:",
    "urn:schemas-upnp-org:service:WANPPPConnection:",
];

/// 一个支持端口映射的 UPnP 服务及其控制端点。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) kind: String,
    pub(crate) host: SocketAddrV4,
    pub(crate) path: String,
}

/// 按标签名迭代 `xml` 中所有 `<name>...</name>` 元素的内容。
fn elements<'a>(mut xml: &'a str, name: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    iter::from_fn(move || {
        let (_, rest) = xml.split_once(&open)?;
        let (content, after) = rest.split_once(&close)?;
        xml = after;
        Some(content)
    })
}

/// 返回第一个 `<name>` 元素的去空白文本。
pub(crate) fn text<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    elements(xml, name).next().map(str::trim)
}

/// 从设备描述中提取位于同一路由器的端口映射服务端点。
pub(crate) fn endpoints(description: &str, host: SocketAddrV4, path: &str) -> Vec<Endpoint> {
    let (base_host, base_path) =
        text(description, "URLBase").and_then(http::split_url).unwrap_or((host, path));
    elements(description, "service")
        .filter_map(|service| {
            let kind = text(service, "serviceType").filter(|kind| maps_ports(kind))?;
            // 还原常见的 XML 实体；`&amp;` 放在最后，免得还原出来的 `&` 又被当成实体的开头。
            let control =
                [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")]
                    .into_iter()
                    .fold(text(service, "controlURL")?.to_owned(), |url, (entity, plain)| {
                        url.replace(entity, plain)
                    });
            let url = if control.contains("://") {
                control
            } else if control.starts_with('/') {
                format!("http://{base_host}{control}")
            } else if !control.is_empty() {
                format!("http://{base_host}{}{control}", base_path.trim_end_matches(|c| c != '/'))
            } else {
                return None;
            };
            let (control_host, control_path) = http::split_url(&url)?;
            (control_host.ip() == host.ip()).then(|| Endpoint {
                kind: kind.to_owned(),
                host: control_host,
                path: control_path.to_owned(),
            })
        })
        .collect()
}

fn maps_ports(kind: &str) -> bool {
    KINDS
        .iter()
        .filter_map(|known| kind.strip_prefix(known))
        .any(|version| !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const ROUTER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 5000);

    fn service(kind: &str, control: &str) -> String {
        format!(
            "<service><serviceType>urn:schemas-upnp-org:service:{kind}</serviceType><controlURL>{control}</controlURL></service>"
        )
    }

    fn found(description: &str) -> Vec<String> {
        let endpoints = endpoints(description, ROUTER, "/desc/root.xml").into_iter();
        endpoints.map(|Endpoint { kind, host, path }| format!("{kind} {host}{path}")).collect()
    }

    #[test]
    fn only_port_mapping_services_on_the_same_router_are_used() {
        let kinds = [
            "Layer3Forwarding:1",
            "WANIPConnection:2",
            "WANPPPConnection:1",
            "WANIPConnection:",
            "WANIPConnection:1x",
        ];
        let description = kinds.map(|kind| service(kind, "/ctl")).concat();
        let lacking = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service><service>";
        assert_eq!(
            found(&format!("<root><device>{description}{lacking}</device></root>")),
            [
                "urn:schemas-upnp-org:service:WANIPConnection:2 192.168.1.1:5000/ctl",
                "urn:schemas-upnp-org:service:WANPPPConnection:1 192.168.1.1:5000/ctl",
            ]
        );
        let base = "<URLBase>http://192.168.1.1:49152/upnp/</URLBase>";
        for (base, control, at) in [
            (
                "",
                " /ctl?a=1&amp;b=&lt;2&gt;&quot;&apos;&amp;lt; ",
                Some("5000/ctl?a=1&b=<2>\"'&lt;"),
            ),
            ("", "ctl/IPConn", Some("5000/desc/ctl/IPConn")),
            ("", "http://192.168.1.1:49152/ctl", Some("49152/ctl")),
            (base, "/ctl", Some("49152/ctl")),
            (base, "ctl", Some("49152/upnp/ctl")),
            ("", "http://192.168.1.2:5000/ctl", None),
            ("<URLBase>http://10.0.0.1/</URLBase>", "/ctl", None),
            ("", "https://192.168.1.1/ctl", None),
            ("", "/ctl here", None),
            ("", "", None),
        ] {
            let found =
                found(&format!("<root>{base}{}</root>", service("WANIPConnection:1", control)));
            let at = at.map(|at| {
                format!("urn:schemas-upnp-org:service:WANIPConnection:1 192.168.1.1:{at}")
            });
            assert_eq!(found, Vec::from_iter(at), "{control}");
        }
    }
}
