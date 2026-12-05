//! UPnP IGD 端口映射客户端：SSDP 发现设备、读取描述 XML、调用 SOAP 动作。

mod description;
mod http;
mod ssdp;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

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
    mapped: Option<Ipv4Addr>,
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

/// 发现 UPnP 路由器并查询其外网地址，不修改任何映射。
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

fn unmapping(host: SocketAddrV4) -> String {
    format!("the device at {} does not map ports", host.ip())
}

impl Service {
    pub(crate) fn router(&self) -> Ipv4Addr {
        *self.endpoint.host.ip()
    }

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

    pub(crate) async fn unmap(&self, protocol: Protocol, port: u16) -> Result<(), String> {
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

    async fn left_behind(&self, protocol: Protocol, port: u16) -> Option<Ipv4Addr> {
        let last = self.mapped?;
        let kept = self.invoke("GetSpecificPortMappingEntry", &entry(protocol, port)).await.ok()?;
        let holder = description::text(&kept, "NewInternalClient")?.parse::<Ipv4Addr>().ok()?;
        (last == holder).then_some(last)
    }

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
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    const KIND: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
    const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
    const MOVED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
    const NEIGHBOUR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);

    struct Table {
        holder: Option<Ipv4Addr>,
        locked: bool,
        actions: Vec<String>,
    }

    async fn router(holder: Option<Ipv4Addr>) -> (Service, Arc<Mutex<Table>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(host) = listener.local_addr().unwrap() else { unreachable!() };
        let table = Arc::new(Mutex::new(Table { holder, locked: false, actions: Vec::new() }));
        let kept = table.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"</s:Envelope>\r\n") {
                    req.push(stream.read_u8().await.unwrap());
                }
                let req = String::from_utf8(req).unwrap();
                let reply = answer(&mut kept.lock().unwrap(), &req);
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let endpoint = Endpoint { kind: KIND.to_owned(), host, path: "/ctl".to_owned() };
        (
            Service {
                endpoint,
                origin: Origin { address: HOME, interface: None },
                permanent: false,
                mapped: None,
            },
            table,
        )
    }

    fn answer(table: &mut Table, request: &str) -> String {
        let (_, action) = request.split_once(&format!("SOAPAction: \"{KIND}#")).unwrap();
        let action = action.split('"').next().unwrap();
        table.actions.push(action.to_owned());
        let client = description::text(request, "NewInternalClient").map(|c| c.parse().unwrap());
        let (status, body) = match action {
            "AddPortMapping" if table.holder.is_none_or(|holder| Some(holder) == client) => {
                table.holder = client;
                (200, String::new())
            }
            "AddPortMapping" => (
                500,
                "<errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription>"
                    .to_owned(),
            ),
            "DeletePortMapping" if table.locked => (
                500,
                "<errorCode>606</errorCode><errorDescription>Action not authorized</errorDescription>"
                    .to_owned(),
            ),
            "DeletePortMapping" => {
                table.holder = None;
                (200, String::new())
            }
            "GetSpecificPortMappingEntry" => match table.holder {
                Some(holder) => (200, format!("<NewInternalClient>{holder}</NewInternalClient>")),
                None => (
                    500,
                    "<errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription>"
                        .to_owned(),
                ),
            },
            other => panic!("unexpected {other}"),
        };
        format!("HTTP/1.1 {status} Answered\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[tokio::test]
    async fn conflict_recovery_neighbour_respect_and_removal_error() {
        let (mut service, table) = router(None).await;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();
        assert_eq!(table.lock().unwrap().holder, Some(HOME));
        service.origin.address = MOVED;
        service.map(Protocol::Tcp, 443, 3600).await.unwrap();
        {
            let t = table.lock().unwrap();
            assert_eq!(t.holder, Some(MOVED));
            assert_eq!(
                t.actions,
                [
                    "AddPortMapping",
                    "AddPortMapping",
                    "GetSpecificPortMappingEntry",
                    "DeletePortMapping",
                    "AddPortMapping"
                ]
            );
        }

        let conflict = "the router refused: ConflictInMappingEntry (error 718)";
        let (mut s1, t1) = router(Some(NEIGHBOUR)).await;
        assert_eq!(s1.map(Protocol::Tcp, 443, 3600).await.unwrap_err(), conflict);
        assert_eq!(t1.lock().unwrap().actions, ["AddPortMapping"]);

        let (mut s2, t2) = router(None).await;
        s2.map(Protocol::Tcp, 443, 3600).await.unwrap();
        t2.lock().unwrap().holder = Some(NEIGHBOUR);
        assert_eq!(s2.map(Protocol::Tcp, 443, 3600).await.unwrap_err(), conflict);

        let (mut s3, t3) = router(None).await;
        s3.map(Protocol::Tcp, 443, 3600).await.unwrap();
        t3.lock().unwrap().locked = true;
        s3.origin.address = MOVED;
        let err = s3.map(Protocol::Tcp, 443, 3600).await.unwrap_err();
        assert!(
            err.contains("is in the way and could not be removed") && err.contains("606"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn description_and_soap_error_paths() {
        let origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let SocketAddr::V4(closed) = closed else { unreachable!() };
        assert!(
            services(origin, closed, "/x")
                .await
                .err()
                .unwrap()
                .contains("could not read the description")
        );

        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(http_addr) = http.local_addr().unwrap() else { unreachable!() };
        let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(search) = ssdp.local_addr().unwrap() else { unreachable!() };
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            for _ in 0..6 {
                let (_, from) = ssdp.recv_from(&mut buf).await.unwrap();
                let ans = format!(
                    "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://{http_addr}/desc.xml\r\n\r\n"
                );
                let _ = ssdp.send_to(ans.as_bytes(), from).await;
            }
        });
        tokio::spawn(async move {
            for body in [
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<root></root>",
                "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<root></root>",
            ] {
                let (mut s, _) = http.accept().await.unwrap();
                let mut b = [0; 512];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(body.as_bytes()).await;
            }
        });
        let wait = Duration::from_millis(50);
        assert!(look(&[search], origin, wait).await.unwrap_err().contains("answered 404"));
        assert!(
            open(&[search], origin, wait, Protocol::Tcp, 80, 60)
                .await
                .err()
                .unwrap()
                .contains("does not map ports")
        );
        assert!(look(&[search], origin, wait).await.unwrap_err().contains("does not map ports"));

        let svc = Service {
            endpoint: Endpoint { kind: KIND.to_owned(), host: closed, path: "/ctl".to_owned() },
            origin,
            permanent: false,
            mapped: None,
        };
        assert!(svc.unmap(Protocol::Tcp, 80).await.unwrap_err().contains("no answer from"));
    }

    #[test]
    fn fault_formatting_cases() {
        let f1 = fault(
            500,
            "<errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription>",
        );
        assert_eq!(
            (f1.code, f1.reason.as_str()),
            (Some(718), "the router refused: ConflictInMappingEntry (error 718)")
        );
        let f2 = fault(
            500,
            "<errorCode>501</errorCode><errorDescription>a\u{1b}[31m</errorDescription>",
        );
        assert_eq!((f2.code, f2.reason.as_str()), (Some(501), "the router refused with error 501"));
        let f3 = fault(404, "<html>Not Found</html>");
        assert_eq!(
            (f3.code, f3.reason.as_str()),
            (None, "the router answered with HTTP status 404")
        );
    }
}
