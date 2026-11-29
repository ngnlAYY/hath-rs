//! UPnP IGD 里用得到的那一点：在局域网里找到路由器，请它把 WAN 口上的一个端口转给本机。

mod description;
mod http;
mod ssdp;
mod xml;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tracing::info;

use self::description::Endpoint;
pub(crate) use self::ssdp::GROUP as SEARCH_GROUP;
use self::ssdp::Search;
use crate::forward::Protocol;
use crate::origin::Origin;

/// 路由器记在映射上的名字。
const DESCRIPTION: &str = "hath-rs";

/// 错误码：这台路由器只肯做不过期的映射。
const ONLY_PERMANENT: u16 = 725;

/// 错误说明写进日志之前，最多留这么长。
const MAX_REASON: usize = 100;

/// 路由器上管端口映射的那个服务。
pub(crate) struct Service {
    endpoint: Endpoint,
    /// 跟它说话时本机的这一头。
    origin: Origin,
    /// 这台路由器只肯做不过期的映射。
    permanent: bool,
}

/// 一次调用没有成。
struct Fault {
    /// 路由器给的 UPnP 错误码。
    code: Option<u16>,
    reason: String,
}

/// 找到路由器，请它把 WAN 口上 protocol 的端口 port 转给本机的同一个端口，为期 lifetime 秒。
/// 搜索从本机的 origin 发往 targets，答复等 wait 这么久；此后跟路由器说话也都从 origin 出门。
pub(crate) async fn open(
    targets: &[SocketAddrV4],
    origin: Origin,
    wait: Duration,
    protocol: Protocol,
    port: u16,
    lifetime: u32,
) -> Result<Service, String> {
    let mut search = Search::start(targets, origin, wait)
        .await
        .map_err(|error| format!("could not search the local network: {error}"))?;
    let mut failure = "no router answered the search".to_owned();
    while let Some((host, path)) = search.next().await {
        match open_at(origin, host, &path, protocol, port, lifetime).await {
            Ok(service) => return Ok(service),
            Err(reason) => failure = reason,
        }
    }
    Err(failure)
}

/// 读一台设备的描述，挨个试里面管端口映射的服务。
async fn open_at(
    origin: Origin,
    host: SocketAddrV4,
    path: &str,
    protocol: Protocol,
    port: u16,
    lifetime: u32,
) -> Result<Service, String> {
    let description = match http::get(origin, host, path).await {
        Ok((200, description)) => description,
        Ok((status, _)) => {
            return Err(format!("{host} answered {status} when asked to describe itself"));
        }
        Err(error) => return Err(format!("could not read the description of {host}: {error}")),
    };
    let mut failure = format!("the device at {} does not map ports", host.ip());
    for endpoint in description::endpoints(&description, host, path) {
        let mut service = Service { endpoint, origin, permanent: false };
        match service.map(protocol, port, lifetime).await {
            Ok(()) => return Ok(service),
            Err(reason) => failure = reason,
        }
    }
    Err(failure)
}

/// 本机从 origin 跟 host 说话时用的地址。
async fn local_address(origin: Origin, host: SocketAddrV4) -> io::Result<Ipv4Addr> {
    let socket = origin.udp().await?;
    // UDP 的 connect 不发包，只是让内核把路选好
    socket.connect(host).await?;
    match socket.local_addr()? {
        SocketAddr::V4(local) => Ok(*local.ip()),
        SocketAddr::V6(_) => Err(io::ErrorKind::AddrNotAvailable.into()),
    }
}

impl Service {
    /// 路由器的地址。
    pub(crate) fn router(&self) -> Ipv4Addr {
        *self.endpoint.host.ip()
    }

    /// 建立转发；已经有了就是续期。端口转给本机此刻跟路由器说话用的地址：每一回都现问，续期的
    /// 时候它可能已经不是建立时的那一个了（比如 DHCP 另给了一个）。
    pub(crate) async fn map(
        &mut self,
        protocol: Protocol,
        port: u16,
        lifetime: u32,
    ) -> Result<(), String> {
        let host = self.endpoint.host;
        let client = local_address(self.origin, host)
            .await
            .map_err(|error| format!("no route to {host}: {error}"))?;
        let lease = if self.permanent { 0 } else { lifetime };
        let added = match self.add(protocol, port, lease, client).await {
            Err(Fault { code: Some(ONLY_PERMANENT), .. }) if !self.permanent => {
                info!(
                    "The router at {} only keeps port mappings that never expire; this one stays behind if the client is killed",
                    self.router()
                );
                self.permanent = true;
                self.add(protocol, port, 0, client).await
            }
            added => added,
        };
        added.map_err(|fault| fault.reason)
    }

    /// 撤销转发。
    pub(crate) async fn unmap(&self, protocol: Protocol, port: u16) -> Result<(), String> {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>"
        );
        self.invoke("DeletePortMapping", &arguments).await.map_err(|fault| fault.reason)
    }

    /// 请路由器记下这条转发，转给本机的地址 client；lease 是租期的秒数，0 表示不过期。
    async fn add(
        &self,
        protocol: Protocol,
        port: u16,
        lease: u32,
        client: Ipv4Addr,
    ) -> Result<(), Fault> {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{DESCRIPTION}</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>"
        );
        self.invoke("AddPortMapping", &arguments).await
    }

    /// 调用服务的一个动作。
    async fn invoke(&self, action: &str, arguments: &str) -> Result<(), Fault> {
        let Endpoint { kind, host, path } = &self.endpoint;
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{kind}\">{arguments}</u:{action}></s:Body></s:Envelope>\r\n"
        );
        let action = format!("\"{kind}#{action}\"");
        match http::post(self.origin, *host, path, &action, &body).await {
            Ok((200, _)) => Ok(()),
            Ok((status, reply)) => Err(fault(status, &reply)),
            Err(error) => {
                Err(Fault { code: None, reason: format!("no answer from {host}: {error}") })
            }
        }
    }
}

/// 路由器没有照办：从它的答复里读出错误码和说明。
fn fault(status: u16, reply: &str) -> Fault {
    let code = xml::text(reply, "errorCode").and_then(|code| code.parse().ok());
    // 说明是路由器随手写的，要进日志：太长的、带控制字符的不要
    let said = xml::text(reply, "errorDescription").filter(|said| {
        !said.is_empty()
            && said.len() <= MAX_REASON
            && said.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic())
    });
    let reason = match (code, said) {
        (Some(code), Some(said)) => format!("the router refused: {said} (error {code})"),
        (Some(code), None) => format!("the router refused with error {code}"),
        (None, _) => format!("the router answered with HTTP status {status}"),
    };
    Fault { code, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_error_code_is_read_from_a_refusal() {
        let reply = "<s:Envelope><s:Body><s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";
        let fault = fault(500, reply);
        assert_eq!(fault.code, Some(718));
        assert_eq!(fault.reason, "the router refused: ConflictInMappingEntry (error 718)");
    }

    #[test]
    fn a_refusal_that_explains_nothing_is_reported_by_what_there_is() {
        let unexplained = fault(
            500,
            "<errorCode>501</errorCode><errorDescription>a\u{1b}[31m</errorDescription>",
        );
        assert_eq!(unexplained.code, Some(501));
        assert_eq!(unexplained.reason, "the router refused with error 501");

        let bare = fault(404, "<html>Not Found</html>");
        assert_eq!(bare.code, None);
        assert_eq!(bare.reason, "the router answered with HTTP status 404");
    }
}
