//! 本机回环假 H@H 服务器与上游文件源（签名与协议格式与真实服务器一致）。

use std::{io, net::Ipv4Addr, sync::Arc};

use hath_protocol::{CLIENT_BUILD, settings::unix_now, sign::Credentials};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

use crate::stock::Stock;

const SIGNED_AT: i32 = 1;
const MAX_HEAD: usize = 16 * 1024;

pub(crate) struct Backend {
    desk: Arc<Desk>,
}

struct Desk {
    credentials: Credentials,
    port: u16,
    settings: Vec<String>,
    p12: Vec<u8>,
    stock: Stock,
    started: Notify,
}

impl Backend {
    pub(crate) async fn open(
        credentials: Credentials,
        client_port: u16,
        stock: Stock,
        p12: Vec<u8>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let settings = [
            "rpc_server_ip=127.0.0.1".into(),
            format!("rpc_server_port={port}"),
            "host=127.0.0.1".into(),
            format!("port={client_port}"),
            "throttle_bytes=2000000000".into(),
            format!("disklimit_bytes={}", 1u64 << 30),
            "diskremaining_bytes=0".into(),
            format!("static_ranges={}", stock.static_ranges()),
        ]
        .into();
        let desk =
            Arc::new(Desk { credentials, port, settings, p12, stock, started: Notify::new() });
        let worker = Arc::clone(&desk);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let desk = Arc::clone(&worker);
                tokio::spawn(async move {
                    if let Err(err) = desk.answer(socket).await {
                        eprintln!("hath-train: the backend could not answer a request: {err}");
                    }
                });
            }
        });
        Ok(Self { desk })
    }

    pub(crate) fn port(&self) -> u16 {
        self.desk.port
    }
    pub(crate) async fn started(&self) {
        self.desk.started.notified().await;
    }
}

impl Desk {
    async fn answer(&self, mut socket: TcpStream) -> io::Result<()> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut buf = [0; 1024];
            let n = socket.read(&mut buf).await?;
            if n == 0 || head.len() > MAX_HEAD {
                return Err(io::Error::other("a request head without an end"));
            }
            head.extend_from_slice(&buf[..n]);
        }
        let target = String::from_utf8_lossy(&head);
        let target = target.split(' ').nth(1).unwrap_or_default();
        let (status, body) =
            self.reply(target).map_or(("404 Not Found", Vec::new()), |b| ("200 OK", b));
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(resp.as_bytes()).await?;
        socket.write_all(&body).await?;
        socket.shutdown().await
    }

    fn reply(&self, target: &str) -> Option<Vec<u8>> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if let Some(id) = path.strip_prefix("/up/") {
            return self.stock.upstream.get(id).map(|c| c.clone().into_bytes());
        }
        if path == "/16/dl" {
            return Some(b"NO_PENDING_DOWNLOADS".to_vec());
        }
        let field =
            |k| query.split('&').filter_map(|f| f.split_once('=')).find(|x| x.0 == k).map(|x| x.1);
        Some(match field("act")? {
            "server_stat" => self.signed(&[
                format!("server_time={}", unix_now()),
                format!("min_client_build={CLIENT_BUILD}"),
                format!("cur_client_build={CLIENT_BUILD}"),
            ]),
            "client_login" | "client_settings" => self.signed(&self.settings),
            "get_cert" => self.p12.clone(),
            "srfetch" => self.signed(&[format!(
                "http://127.0.0.1:{}/up/{}",
                self.port,
                field("add")?.rsplit(';').next()?
            )]),
            "client_start" => {
                self.started.notify_one();
                self.signed(&[])
            }
            _ => self.signed(&[]),
        })
    }

    fn signed(&self, lines: &[String]) -> Vec<u8> {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut answer =
            format!("OK-{SIGNED_AT}-{}", self.credentials.response_signature(SIGNED_AT, &refs));
        for line in refs {
            answer.push('\n');
            answer.push_str(line);
        }
        answer.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use hath_protocol::rpc::parse_response;
    use tokio::time::timeout;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    #[tokio::test]
    async fn backend_serves_signed_rpc_upstream_and_start_signal() {
        let creds = Credentials::new(7, KEY).unwrap();
        let stock = Stock {
            files: Vec::new(),
            upstream: HashMap::from([("there".into(), "content".into())]),
        };
        let backend = Backend::open(creds.clone(), 4001, stock, b"p12".to_vec()).await.unwrap();
        let port = backend.port();
        let parse = |raw| parse_response(&String::from_utf8(raw).unwrap(), &creds).unwrap();
        let d = &backend.desk;

        assert_eq!(parse(d.reply("/15/rpc?act=client_login&add=").unwrap()), d.settings);
        assert_eq!(parse(d.reply("/15/rpc?act=client_settings&add=").unwrap()), d.settings);
        assert!(parse(d.reply("/15/rpc?act=still_alive&add=").unwrap()).is_empty());
        assert!(
            parse(d.reply("/15/rpc?act=server_stat&add=").unwrap())[0].starts_with("server_time=")
        );
        let asked = creds.rpc_query("srfetch", "1;org;there", 5);
        assert_eq!(
            parse(d.reply(&format!("/15/rpc?{asked}")).unwrap()),
            [format!("http://127.0.0.1:{port}/up/there")]
        );
        assert_eq!(d.reply("/15/rpc?actkey=server_stat&act=get_cert").unwrap(), b"p12");
        assert_eq!(d.reply("/15/rpc?actkey=get_cert"), None);
        assert_eq!(d.reply("/16/dl?gid=1").unwrap(), b"NO_PENDING_DOWNLOADS");

        let hit = |req: &'static str| async move {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        };
        assert!(hit("GET /up/there HTTP/1.1\r\n\r\n").await.ends_with("\r\n\r\ncontent"));
        assert!(hit("GET /up/missing HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 404 "));
        assert!(
            hit("GET /15/rpc?act=client_start&add= HTTP/1.1\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        timeout(Duration::from_secs(5), backend.started()).await.unwrap();

        let mut bad = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        bad.write_all(b"GET /incomplete").await.unwrap();
        bad.shutdown().await.unwrap();
        assert_eq!(bad.read_to_end(&mut Vec::new()).await.unwrap(), 0);
    }
}
