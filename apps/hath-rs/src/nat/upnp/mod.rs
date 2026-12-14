//! UPnP IGD 端口映射客户端：SSDP 发现设备、读取描述 XML、调用 SOAP 动作。

mod description;
mod http;
mod ssdp;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::time::Instant;
use tracing::info;

use self::description::Endpoint;
pub(crate) use self::ssdp::GROUP as SEARCH_GROUP;
use self::ssdp::Search;
use crate::nat::forward::Protocol;
use crate::nat::origin::Origin;

const DESCRIPTION: &str = "hath-rs";
const ONLY_PERMANENT: u16 = 725;
const CONFLICT: u16 = 718;
const MAX_REASON: usize = 100;

/// 路由器上的 UPnP 端口映射服务句柄。
pub(crate) struct Service {
    endpoint: Endpoint,
    origin: Origin,
    permanent: bool,
    /// 上一回把端口映射给了本机的哪个地址、在什么时候。
    mapped: Option<(Ipv4Addr, Instant)>,
}

struct Fault {
    code: Option<u16>,
    reason: String,
}

pub(crate) async fn open(
    targets: &[SocketAddrV4],
    origin: Origin,
    wait: Duration,
    protocol: Protocol,
    port: u16,
    lease: Duration,
) -> Result<Service, String> {
    first(targets, origin, wait, |host, services| async move {
        let mut failure = unmapping(host);
        for mut service in services {
            match service.map(protocol, port, lease).await {
                Ok(()) => return Ok(service),
                Err(reason) => failure = reason,
            }
        }
        Err(failure)
    })
    .await
}

/// 发现 UPnP 路由器并查询其外网地址，不修改任何映射。
pub(crate) async fn look(
    targets: &[SocketAddrV4],
    origin: Origin,
    wait: Duration,
) -> Result<(Ipv4Addr, Result<Ipv4Addr, String>), String> {
    first(targets, origin, wait, |host, services| async move {
        let mut outer = Err(unmapping(host));
        for service in &services {
            outer = service.outer_address().await;
            if outer.is_ok() {
                break;
            }
        }
        if services.is_empty() { Err(unmapping(host)) } else { Ok((*host.ip(), outer)) }
    })
    .await
}

/// 搜索路由器，对每个答复的设备读出端口映射服务交给 `attempt`，返回第一个成功的结果或最后的原因。
async fn first<T, F: Future<Output = Result<T, String>>>(
    targets: &[SocketAddrV4],
    origin: Origin,
    wait: Duration,
    mut attempt: impl FnMut(SocketAddrV4, Vec<Service>) -> F,
) -> Result<T, String> {
    let mut search = Search::start(targets, origin, wait)
        .await
        .map_err(|error| format!("could not search the local network: {error}"))?;
    let mut failure = "no router answered the search".to_owned();
    while let Some((host, path)) = search.next().await {
        let attempted = async {
            let description = match http::get(origin, host, &path).await {
                Ok((200, description)) => description,
                Ok((status, _)) => {
                    return Err(format!("{host} answered {status} when asked to describe itself"));
                }
                Err(error) => {
                    return Err(format!("could not read the description of {host}: {error}"));
                }
            };
            let endpoints = description::endpoints(&description, host, &path).into_iter();
            let service = |endpoint| Service { endpoint, origin, permanent: false, mapped: None };
            attempt(host, endpoints.map(service).collect()).await
        };
        match attempted.await {
            Ok(found) => return Ok(found),
            Err(reason) => failure = reason,
        }
    }
    Err(failure)
}

fn unmapping(host: SocketAddrV4) -> String {
    format!("the device at {} does not map ports", host.ip())
}

impl Service {
    pub(crate) fn router(&self) -> Ipv4Addr {
        *self.endpoint.host.ip()
    }

    /// 添加映射。端口上已有的映射挡路时，它指着本机现在或上一回的地址才删掉重加，别人的不动。
    pub(crate) async fn map(
        &mut self,
        protocol: Protocol,
        port: u16,
        lease: Duration,
    ) -> Result<(), String> {
        let host = self.endpoint.host;
        let client = self
            .origin
            .facing(host)
            .await
            .map_err(|error| format!("no route to {host}: {error}"))?;
        let mut added = self.request(protocol, port, lease, client).await;
        if let Err(Fault { code: Some(CONFLICT), .. }) = &added
            && let Some(left) = self.holder(protocol, port).await
            && (left == client || self.mapped.is_some_and(|(last, _)| last == left))
        {
            self.delete(protocol, port).await.map_err(|reason| {
                format!(
                    "the mapping this client left for {left} is in the way and could not be removed: {reason}"
                )
            })?;
            info!(
                "Removed the port mapping this client left for {left} on the router at {}: it stood in the way of the one for {client}",
                self.router()
            );
            added = self.request(protocol, port, lease, client).await;
        }
        added.map_err(|fault| fault.reason)?;
        self.mapped = Some((client, Instant::now()));
        Ok(())
    }

    /// 照看映射：租期没过半、路由器上的映射也还指着本机，就只问这一句，不动路由器上的东西；
    /// 不然（租期过半、路由器重启后映射没了、本机换了地址）重新添加。
    pub(crate) async fn renew(
        &mut self,
        protocol: Protocol,
        port: u16,
        lease: Duration,
    ) -> Result<(), String> {
        if let Some((client, since)) = self.mapped
            && since.elapsed() < lease / 2
            && self.origin.facing(self.endpoint.host).await.ok() == Some(client)
            && self.holder(protocol, port).await == Some(client)
        {
            return Ok(());
        }
        self.map(protocol, port, lease).await
    }

    /// 撤销本机的映射；路由器说这个端口现在转给了别人，就不动它。
    pub(crate) async fn unmap(&self, protocol: Protocol, port: u16) -> Result<(), String> {
        match (self.holder(protocol, port).await, self.mapped) {
            (Some(holder), Some((client, _))) if holder != client => Ok(()),
            _ => self.delete(protocol, port).await,
        }
    }

    async fn delete(&self, protocol: Protocol, port: u16) -> Result<(), String> {
        self.invoke("DeletePortMapping", &entry(protocol, port))
            .await
            .map(drop)
            .map_err(|fault| fault.reason)
    }

    async fn outer_address(&self) -> Result<Ipv4Addr, String> {
        let reply = self.invoke("GetExternalIPAddress", "").await.map_err(|fault| fault.reason)?;
        description::text(&reply, "NewExternalIPAddress")
            .and_then(|address| address.parse().ok())
            .filter(|address: &Ipv4Addr| !address.is_unspecified())
            .ok_or_else(|| "the router has no outer address to tell".to_owned())
    }

    /// 添加映射；路由器只收永不过期的映射时改用租期 0 再试，之后一直如此。
    async fn request(
        &mut self,
        protocol: Protocol,
        port: u16,
        lease: Duration,
        client: Ipv4Addr,
    ) -> Result<(), Fault> {
        loop {
            let lease = if self.permanent { 0 } else { lease.as_secs().max(1) };
            let arguments = format!(
                "{}<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{DESCRIPTION}</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>",
                entry(protocol, port)
            );
            match self.invoke("AddPortMapping", &arguments).await {
                Err(Fault { code: Some(ONLY_PERMANENT), .. }) if !self.permanent => {
                    info!(
                        "The router at {} only keeps port mappings that never expire; this one stays behind if the client is killed",
                        self.router()
                    );
                    self.permanent = true;
                }
                added => return added.map(drop),
            }
        }
    }

    /// 路由器上这个端口现在转给哪个内部地址。
    async fn holder(&self, protocol: Protocol, port: u16) -> Option<Ipv4Addr> {
        let kept = self.invoke("GetSpecificPortMappingEntry", &entry(protocol, port)).await.ok()?;
        description::text(&kept, "NewInternalClient")?.parse().ok()
    }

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

fn entry(protocol: Protocol, port: u16) -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>"
    )
}

fn fault(status: u16, reply: &str) -> Fault {
    let code = description::text(reply, "errorCode").and_then(|code| code.parse().ok());
    let said = description::text(reply, "errorDescription").filter(|said| {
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
    use crate::nat::tests::{Router, logs, refusing};

    const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
    const MOVED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
    const NEIGHBOUR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
    const WAIT: Duration = Duration::from_millis(50);
    const LEASE: Duration = Duration::from_secs(3600);
    const ANYWHERE: Origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };

    #[tokio::test]
    async fn only_the_mapping_this_client_left_behind_is_removed() {
        let _logs = logs();
        let router = Router::start().await;
        let at = |address| Origin { address, interface: None };
        let conflict = "the router refused: ConflictInMappingEntry (error 718)";
        router.table.lock().unwrap().holder = Some(NEIGHBOUR);
        let search = [router.search];
        // 机器正忙时 WAIT 这么短的工夫里可能等不到路由器回话：没等到就再搜
        let open = async |from| loop {
            let opened = open(&search, at(from), WAIT, Protocol::Tcp, 443, LEASE).await;
            if opened.as_ref().err().is_none_or(|error| error != "no router answered the search") {
                return opened;
            }
        };
        let actions = || {
            let calls = std::mem::take(&mut router.table.lock().unwrap().calls);
            calls.into_iter().map(|(action, _)| action).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(open(HOME).await.err().unwrap(), conflict);
        router.table.lock().unwrap().holder = None;
        let mut service = open(HOME).await.unwrap();
        let asked = "GetSpecificPortMappingEntry";
        assert_eq!(actions(), format!("AddPortMapping {asked} AddPortMapping"));
        // 租期没过半、映射还在：只问一句。路由器重启过、映射没了：再加上
        service.renew(Protocol::Tcp, 443, LEASE).await.unwrap();
        router.table.lock().unwrap().holder = None;
        service.renew(Protocol::Tcp, 443, LEASE).await.unwrap();
        assert_eq!(actions(), format!("{asked} {asked} AddPortMapping"));
        // 本机换了地址，先前留下的映射挡路：删掉再加
        service.origin = at(MOVED);
        service.renew(Protocol::Tcp, 443, LEASE).await.unwrap();
        assert_eq!(actions(), format!("AddPortMapping {asked} DeletePortMapping AddPortMapping"));
        // 别人的映射不动，撤销时也不动
        router.table.lock().unwrap().holder = Some(NEIGHBOUR);
        assert_eq!(service.map(Protocol::Tcp, 443, LEASE).await.unwrap_err(), conflict);
        service.unmap(Protocol::Tcp, 443).await.unwrap();
        assert_eq!(router.table.lock().unwrap().holder, Some(NEIGHBOUR));
        // 上一回运行留下的映射还指着本机，路由器却连它也算冲突：删掉再加
        router.table.lock().unwrap().strict = true;
        router.table.lock().unwrap().holder = Some(HOME);
        open(HOME).await.unwrap();
        router.table.lock().unwrap().strict = false;
        // 自己留下的删不掉时说清楚
        router.table.lock().unwrap().holder = Some(MOVED);
        router.table.lock().unwrap().locked = true;
        service.origin = at(HOME);
        let error = service.map(Protocol::Tcp, 443, LEASE).await.unwrap_err();
        assert!(error.contains("for 127.0.0.5 is in the way and could not be removed"), "{error}");
        assert!(error.ends_with("Action not authorized (error 606)"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn routers_that_cannot_be_used_are_told_apart() {
        let router = Router::start().await;
        let search = [router.search];
        for (described, reason) in [
            (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                "answered 404 when asked to describe itself",
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<root></root>", "does not map ports"),
            ("", "could not read the description of"),
        ] {
            router.table.lock().unwrap().described = Some(described);
            assert!(look(&search, ANYWHERE, WAIT).await.unwrap_err().contains(reason), "{reason}");
            let opened = open(&search, ANYWHERE, WAIT, Protocol::Tcp, 80, LEASE).await;
            assert!(opened.err().unwrap().contains(reason), "{reason}");
        }
        router.table.lock().unwrap().described = None;
        for (outer, reason) in [
            ("0.0.0.0", "the router has no outer address to tell"),
            ("", "the router refused: ActionFailed (error 501)"),
        ] {
            router.table.lock().unwrap().outer = outer;
            assert_eq!(look(&search, ANYWHERE, WAIT).await.unwrap().1.unwrap_err(), reason);
        }
        let searched = look(&[], ANYWHERE, WAIT).await.unwrap_err();
        assert!(searched.starts_with("could not search the local network"), "{searched}");
        let nowhere = Origin { interface: Some("no-such-nic0"), ..ANYWHERE };
        let endpoint = Endpoint { kind: String::new(), host: refusing(), path: "/".to_owned() };
        let mut gone = Service { endpoint, origin: ANYWHERE, permanent: false, mapped: None };
        assert!(gone.unmap(Protocol::Tcp, 80).await.unwrap_err().starts_with("no answer from"));
        gone.origin = nowhere;
        assert!(gone.map(Protocol::Tcp, 80, LEASE).await.unwrap_err().starts_with("no route to"));
    }

    #[test]
    fn what_a_router_says_is_repeated_only_when_it_is_plain_text() {
        let said = |reply| fault(500, reply).reason;
        let control = "<errorCode>501</errorCode><errorDescription>a\u{1b}[31m</errorDescription>";
        assert_eq!(said(control), "the router refused with error 501");
        assert_eq!(said("<html>Not Found</html>"), "the router answered with HTTP status 500");
    }
}
