//! UPnP 设备描述 XML 解析：提取标签文本、还原实体并定位端口映射控制端点。

use std::borrow::Cow;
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

fn find_tag(xml: &str, name: &str, closing: bool) -> Option<(usize, usize)> {
    let prefix = if closing { "</" } else { "<" };
    let (mut search, mut offset) = (xml, 0);
    while let Some(i) = search.find(prefix) {
        let after = &search[i + prefix.len()..];
        if after.starts_with(name) && after.as_bytes().get(name.len()) == Some(&b'>') {
            return Some((offset + i, offset + i + prefix.len() + name.len() + 1));
        }
        let step = i + prefix.len();
        offset += step;
        search = &search[step..];
    }
    None
}

/// 按标签名迭代 `xml` 中所有 `<name>...</name>` 元素的内容（不堆分配）。
pub(crate) fn elements<'a, 'b>(
    mut xml: &'a str,
    name: &'b str,
) -> impl Iterator<Item = &'a str> + use<'a, 'b> {
    iter::from_fn(move || {
        let (_, start) = find_tag(xml, name, false)?;
        let (end, after) = find_tag(&xml[start..], name, true)?;
        let content = &xml[start..start + end];
        xml = &xml[start + after..];
        Some(content)
    })
}

/// 返回第一个 `<name>` 元素的去空白文本。
pub(crate) fn text<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    elements(xml, name).next().map(str::trim)
}

/// 还原常见 XML 实体；不含 `&` 时零分配。
pub(crate) fn unescape(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let replaced =
            [("&lt;", '<'), ("&gt;", '>'), ("&quot;", '"'), ("&apos;", '\''), ("&amp;", '&')]
                .into_iter()
                .find_map(|(ent, ch)| tail.strip_prefix(ent).map(|next| (ch, next)));
        match replaced {
            Some((ch, next)) => {
                out.push(ch);
                rest = next;
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// 从设备描述中提取位于同一路由器的端口映射服务端点。
pub(crate) fn endpoints(description: &str, host: SocketAddrV4, path: &str) -> Vec<Endpoint> {
    let (base_host, base_path) =
        text(description, "URLBase").and_then(http::split_url).unwrap_or((host, path));
    elements(description, "service")
        .filter_map(|service| {
            let kind = text(service, "serviceType").filter(|kind| maps_ports(kind))?;
            let control = unescape(text(service, "controlURL")?);
            let (control_host, control_path) = locate(&control, base_host, base_path)?;
            (control_host.ip() == host.ip()).then(|| Endpoint {
                kind: kind.to_owned(),
                host: control_host,
                path: control_path,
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

fn locate(
    control: &str,
    base_host: SocketAddrV4,
    base_path: &str,
) -> Option<(SocketAddrV4, String)> {
    let url: Cow<'_, str> = if control.is_empty() {
        return None;
    } else if control.contains("://") {
        Cow::Borrowed(control)
    } else if control.starts_with('/') {
        Cow::Owned(format!("http://{base_host}{control}"))
    } else {
        let directory = &base_path[..=base_path.rfind('/')?];
        Cow::Owned(format!("http://{base_host}{directory}{control}"))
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
            .map(|e| (e.kind, e.host.to_string(), e.path))
            .collect()
    }

    #[test]
    fn xml_elements_and_entity_unescaping() {
        let xml = "<list><item> a </item><items>no</items><item>b</item><item>cut";
        assert_eq!(elements(xml, "item").collect::<Vec<_>>(), [" a ", "b"]);
        assert_eq!(text(xml, "item"), Some("a"));
        assert_eq!(text(xml, "items"), Some("no"));
        assert_eq!(text(xml, "other"), None);
        assert_eq!(unescape("/ctl?a=1&amp;b=&lt;2&gt;&quot;&apos;&x"), "/ctl?a=1&b=<2>\"'&x");
        assert_eq!(unescape("&amp;lt;"), "&lt;");
        assert!(matches!(unescape("plain"), Cow::Borrowed("plain")));
    }

    #[test]
    fn port_mapping_services_and_control_urls() {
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

        for bad in [
            service(kind, "http://192.168.1.2:5000/ctl"),
            service(kind, "https://192.168.1.1/ctl"),
            service(kind, ""),
            service(kind, "/ctl here"),
            service("urn:schemas-upnp-org:service:WANIPConnection:1\"x", "/ctl"),
            service("urn:schemas-upnp-org:service:WANIPConnection:", "/ctl"),
        ] {
            assert_eq!(found(&format!("<root>{bad}</root>")), [], "{bad}");
        }
        let elsewhere =
            format!("<root><URLBase>http://10.0.0.1/</URLBase>{}</root>", service(kind, "/ctl"));
        assert_eq!(found(&elsewhere), []);
    }
}
