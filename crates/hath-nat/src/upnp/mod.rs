//! UPnP IGD 里用得到的那一点：在局域网里找到路由器，请它把 WAN 口上的一个端口转给本机。

mod description;
mod http;
mod ssdp;
mod xml;

use std::net::{Ipv4Addr, SocketAddrV4};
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

/// 错误码：这个外部端口已经转给别的地址了。
const CONFLICT: u16 = 718;

/// 错误说明写进日志之前，最多留这么长。
const MAX_REASON: usize = 100;

/// 路由器上管端口映射的那个服务。
pub(crate) struct Service {
    endpoint: Endpoint,
    /// 跟它说话时本机的这一头。
    origin: Origin,
    /// 这台路由器只肯做不过期的映射。
    permanent: bool,
    /// 上一回做成时，端口转给了本机的这个地址；None 是还没有做成过。
    mapped: Option<Ipv4Addr>,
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

/// 找到会转发端口的路由器，问它外侧的地址，什么也不改。返回路由器的地址和它外侧的地址；
/// 路由器找到了、地址却没有问出来的话，后一项是缘故。
pub(crate) async fn look(
    targets: &[SocketAddrV4],
    origin: Origin,
    wait: Duration,
) -> Result<(Ipv4Addr, Result<Ipv4Addr, String>), String> {
    let mut search = Search::start(targets, origin, wait)
        .await
        .map_err(|error| format!("could not search the local network: {error}"))?;
    let mut failure = "no router answered the search".to_owned();
    while let Some((host, path)) = search.next().await {
        let services = match services(origin, host, &path).await {
            Ok(services) => services,
            Err(reason) => {
                failure = reason;
                continue;
            }
        };
        let mut outer = Err(unmapping(host));
        for service in &services {
            outer = service.outer_address().await;
            if outer.is_ok() {
                break;
            }
        }
        if !services.is_empty() {
            return Ok((*host.ip(), outer));
        }
        failure = unmapping(host);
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
    let mut failure = unmapping(host);
    for mut service in services(origin, host, path).await? {
        match service.map(protocol, port, lifetime).await {
            Ok(()) => return Ok(service),
            Err(reason) => failure = reason,
        }
    }
    Err(failure)
}

/// 读一台设备的描述，列出里面管端口映射的服务。
async fn services(origin: Origin, host: SocketAddrV4, path: &str) -> Result<Vec<Service>, String> {
    let description = match http::get(origin, host, path).await {
        Ok((200, description)) => description,
        Ok((status, _)) => {
            return Err(format!("{host} answered {status} when asked to describe itself"));
        }
        Err(error) => return Err(format!("could not read the description of {host}: {error}")),
    };
    let endpoints = description::endpoints(&description, host, path);
    let service = |endpoint| Service { endpoint, origin, permanent: false, mapped: None };
    Ok(endpoints.into_iter().map(service).collect())
}

/// host 上的设备不管端口映射。
fn unmapping(host: SocketAddrV4) -> String {
    format!("the device at {} does not map ports", host.ip())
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
        let client = self
            .origin
            .facing(host)
            .await
            .map_err(|error| format!("no route to {host}: {error}"))?;
        let mut added = self.request(protocol, port, lifetime, client).await;
        // 本机换过地址的话，路由器上还留着转给旧地址的那一条，新的它不收：自己留下的自己撤
        if let Err(Fault { code: Some(CONFLICT), .. }) = &added
            && let Some(left) = self.left_behind(protocol, port).await
        {
            self.unmap(protocol, port).await.map_err(|reason| {
                format!(
                    "the mapping this client left for {left} is in the way and could not be removed: {reason}"
                )
            })?;
            info!(
                "Removed the port mapping this client left for {left} on the router at {}: it stood in the way of the one for {client}",
                self.router()
            );
            added = self.request(protocol, port, lifetime, client).await;
        }
        added.map_err(|fault| fault.reason)?;
        self.mapped = Some(client);
        Ok(())
    }

    /// 撤销转发。
    pub(crate) async fn unmap(&self, protocol: Protocol, port: u16) -> Result<(), String> {
        self.invoke("DeletePortMapping", &entry(protocol, port))
            .await
            .map(drop)
            .map_err(|fault| fault.reason)
    }

    /// 路由器外侧的地址。只问不改。
    async fn outer_address(&self) -> Result<Ipv4Addr, String> {
        let reply = self.invoke("GetExternalIPAddress", "").await.map_err(|fault| fault.reason)?;
        xml::text(&reply, "NewExternalIPAddress")
            .and_then(|address| address.parse().ok())
            // 没有连上外面的时候，有的路由器报的是 0.0.0.0
            .filter(|address: &Ipv4Addr| !address.is_unspecified())
            .ok_or_else(|| "the router has no outer address to tell".to_owned())
    }

    /// 请路由器把端口转给本机的地址 client，为期 lifetime 秒；它只肯做不过期的，就做不过期的。
    async fn request(
        &mut self,
        protocol: Protocol,
        port: u16,
        lifetime: u32,
        client: Ipv4Addr,
    ) -> Result<(), Fault> {
        let lease = if self.permanent { 0 } else { lifetime };
        match self.add(protocol, port, lease, client).await {
            Err(Fault { code: Some(ONLY_PERMANENT), .. }) if !self.permanent => {
                info!(
                    "The router at {} only keeps port mappings that never expire; this one stays behind if the client is killed",
                    self.router()
                );
                self.permanent = true;
                self.add(protocol, port, 0, client).await
            }
            added => added,
        }
    }

    /// 路由器上这个端口要是还转给本机上一回用的地址，返回那个地址：那一条是自己留下的，可以
    /// 撤。转给别的地址的是别人的，不去动它。
    async fn left_behind(&self, protocol: Protocol, port: u16) -> Option<Ipv4Addr> {
        let last = self.mapped?;
        let kept = self.invoke("GetSpecificPortMappingEntry", &entry(protocol, port)).await.ok()?;
        let holder = xml::text(&kept, "NewInternalClient")?.parse::<Ipv4Addr>().ok()?;
        (last == holder).then_some(last)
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
        self.invoke("AddPortMapping", &arguments).await.map(drop)
    }

    /// 调用服务的一个动作，返回它的答复。
    async fn invoke(&self, action: &str, arguments: &str) -> Result<String, Fault> {
        let Endpoint { kind, host, path } = &self.endpoint;
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{kind}\">{arguments}</u:{action}></s:Body></s:Envelope>\r\n"
        );
        let action = format!("\"{kind}#{action}\"");
        match http::post(self.origin, *host, path, &action, &body).await {
            Ok((200, reply)) => Ok(reply),
            Ok((status, reply)) => Err(fault(status, &reply)),
            Err(error) => {
                Err(Fault { code: None, reason: format!("no answer from {host}: {error}") })
            }
        }
    }
}

/// 指明路由器上的一条转发的那几个参数：哪种协议的哪个外部端口。
fn entry(protocol: Protocol, port: u16) -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>"
    )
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
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    const KIND: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

    /// 本机先后用的两个地址，和局域网里的另一台机器。
    const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
    const MOVED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
    const NEIGHBOUR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);

    /// 假路由器上的那一个端口：眼下转给谁、肯不肯撤，和历次被调用的动作。
    struct Table {
        holder: Option<Ipv4Addr>,
        /// 撤销一概不许，像 miniupnpd 的 secure mode 对待别的地址的映射那样。
        locked: bool,
        actions: Vec<String>,
    }

    /// 一台假路由器，它的那个端口眼下转给 holder；已经转给别的地址的，再来要就像 miniupnpd
    /// 那样答 718。返回从 HOME 跟它说话的 Service，和它的那张表。
    async fn router(holder: Option<Ipv4Addr>) -> (Service, Arc<Mutex<Table>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(host) = listener.local_addr().unwrap() else {
            panic!("the listener is not on IPv4");
        };
        let table = Arc::new(Mutex::new(Table { holder, locked: false, actions: Vec::new() }));
        let kept = table.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                let reply = answer(&mut kept.lock().unwrap(), &request);
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let endpoint = Endpoint { kind: KIND.to_owned(), host, path: "/ctl".to_owned() };
        let origin = Origin { address: HOME, interface: None };
        (Service { endpoint, origin, permanent: false, mapped: None }, table)
    }

    /// 读一个请求：正文到信封合上为止。
    async fn read_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        while !request.ends_with(b"</s:Envelope>\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(request).unwrap()
    }

    /// 假路由器照着表答复一次调用。
    fn answer(table: &mut Table, request: &str) -> String {
        let (_, action) = request.split_once(&format!("SOAPAction: \"{KIND}#")).unwrap();
        let action = action.split('"').next().unwrap();
        table.actions.push(action.to_owned());
        let client = xml::text(request, "NewInternalClient").map(|client| client.parse().unwrap());
        let (status, body) = match action {
            "AddPortMapping" if table.holder.is_none_or(|holder| Some(holder) == client) => {
                table.holder = client;
                (200, String::new())
            }
            "AddPortMapping" => (500, refusal(718, "ConflictInMappingEntry")),
            "DeletePortMapping" if table.locked => (500, refusal(606, "Action not authorized")),
            "DeletePortMapping" => {
                table.holder = None;
                (200, String::new())
            }
            "GetSpecificPortMappingEntry" => match table.holder {
                Some(holder) => (200, format!("<NewInternalClient>{holder}</NewInternalClient>")),
                None => (500, refusal(714, "NoSuchEntryInArray")),
            },
            other => panic!("the router was asked to {other}"),
        };
        format!("HTTP/1.1 {status} Answered\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    fn refusal(code: u16, said: &str) -> String {
        format!("<errorCode>{code}</errorCode><errorDescription>{said}</errorDescription>")
    }

    #[tokio::test]
    async fn the_mapping_follows_this_machine_to_its_new_address() {
        let (mut service, table) = router(None).await;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();
        assert_eq!(table.lock().unwrap().holder, Some(HOME));

        service.origin.address = MOVED;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();

        let table = table.lock().unwrap();
        assert_eq!(table.holder, Some(MOVED));
        assert_eq!(
            table.actions,
            [
                "AddPortMapping",
                "AddPortMapping",
                "GetSpecificPortMappingEntry",
                "DeletePortMapping",
                "AddPortMapping"
            ]
        );
    }

    #[tokio::test]
    async fn a_mapping_that_someone_else_holds_is_left_alone() {
        let conflict = "the router refused: ConflictInMappingEntry (error 718)";
        // 自己从没做成过：占着端口的那一条不会是自己的，问都不必问
        let (mut service, table) = router(Some(NEIGHBOUR)).await;
        assert_eq!(service.map(Protocol::Tcp, 443, 3600).await.unwrap_err(), conflict);
        assert_eq!(table.lock().unwrap().actions, ["AddPortMapping"]);

        // 做成过，后来端口到了别人手里（比如自己的那一条过期了）
        let (mut service, table) = router(None).await;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();
        table.lock().unwrap().holder = Some(NEIGHBOUR);
        assert_eq!(service.map(Protocol::Tcp, 443, 3600).await.unwrap_err(), conflict);
        let table = table.lock().unwrap();
        assert_eq!(table.holder, Some(NEIGHBOUR));
        assert_eq!(
            table.actions,
            ["AddPortMapping", "AddPortMapping", "GetSpecificPortMappingEntry"]
        );
    }

    #[tokio::test]
    async fn a_router_that_will_not_let_the_old_mapping_go_is_reported() {
        let (mut service, table) = router(None).await;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();
        table.lock().unwrap().locked = true;

        service.origin.address = MOVED;
        let error = service.map(Protocol::Tcp, 443, 3600).await.unwrap_err();

        assert_eq!(
            error,
            "the mapping this client left for 127.0.0.4 is in the way and could not be removed: the router refused: Action not authorized (error 606)"
        );
        assert_eq!(table.lock().unwrap().holder, Some(HOME));
    }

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
