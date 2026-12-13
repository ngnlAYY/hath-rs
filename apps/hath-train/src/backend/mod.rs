//! 本机回环假 H@H 服务器与上游文件源（签名与协议格式与真实服务器一致），以及训练用的缓存与上游文件。

use std::collections::{BTreeSet, HashMap};
use std::{fs, io, net::Ipv4Addr, path::Path, sync::Arc};

use hath_protocol::{
    CLIENT_BUILD,
    hvfile::HvFile,
    settings::unix_now,
    sign::{Credentials, sha1_hex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

use crate::Failure;

const SIGNED_AT: i32 = 1;
const MAX_HEAD: usize = 16 * 1024;
/// 预置 15 个缓存文件（字节数, 个数）与 16 个 1 MiB 上游文件；字节数都是 64 的倍数。
const CACHED: [(usize, usize); 5] =
    [(4 << 10, 4), (128 << 10, 4), (512 << 10, 4), (2 << 20, 2), (8 << 20, 1)];
const UPSTREAM: (usize, usize) = (1 << 20, 16);

/// 生成训练用的文件：缓存的写进 `cache_dir`，上游的按 fileid 留在内存里，供客户端头一次被访问时回源；
/// 返回全部文件，缓存的在前。
pub(crate) fn lay_in(cache_dir: &Path) -> Result<(Vec<HvFile>, HashMap<String, String>), Failure> {
    let (mut files, mut upstream) = (Vec::new(), HashMap::new());
    let layout = CACHED.map(|c| (true, c)).into_iter().chain([(false, UPSTREAM)]);
    for (cached, (size, count)) in layout {
        for _ in 0..count {
            // 64 个随机字符重复到整个文件：各个文件内容不同，生成又快。
            let unit: String = std::iter::repeat_with(fastrand::alphanumeric).take(64).collect();
            let content = unit.repeat(size / 64);
            let file = HvFile::parse(&format!("{}-{size}-jpg", sha1_hex(&content)))
                .ok_or("a malformed file name")?;
            if cached {
                let path = file.local_path(cache_dir);
                fs::create_dir_all(path.parent().unwrap_or(cache_dir))?;
                fs::write(path, content)?;
            } else {
                upstream.insert(file.to_string(), content);
            }
            files.push(file);
        }
    }
    Ok((files, upstream))
}

pub(crate) struct Backend {
    credentials: Credentials,
    pub(crate) port: u16,
    settings: Vec<String>,
    p12: Vec<u8>,
    upstream: HashMap<String, String>,
    /// 客户端报告了启动完成（`client_start`）。
    pub(crate) ready: Notify,
}

impl Backend {
    pub(crate) async fn open(
        credentials: Credentials,
        client_port: u16,
        files: &[HvFile],
        upstream: HashMap<String, String>,
        p12: Vec<u8>,
    ) -> io::Result<Arc<Self>> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let ranges: BTreeSet<String> =
            files.iter().map(|f| format!("{:04x}", f.static_range())).collect();
        let settings = [
            "rpc_server_ip=127.0.0.1".into(),
            format!("rpc_server_port={port}"),
            "host=127.0.0.1".into(),
            format!("port={client_port}"),
            "throttle_bytes=2000000000".into(),
            format!("disklimit_bytes={}", 1u64 << 30),
            "diskremaining_bytes=0".into(),
            format!("static_ranges={}", Vec::from_iter(ranges).join(";")),
        ]
        .into();
        let backend =
            Arc::new(Self { credentials, port, settings, p12, upstream, ready: Notify::new() });
        let worker = Arc::clone(&backend);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let backend = Arc::clone(&worker);
                tokio::spawn(async move {
                    if let Err(err) = backend.answer(socket).await {
                        eprintln!("hath-train: the backend could not answer a request: {err}");
                    }
                });
            }
        });
        Ok(backend)
    }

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
            return self.upstream.get(id).map(|c| c.clone().into_bytes());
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
                field("add")?.rsplit(';').next().unwrap_or_default()
            )]),
            "client_start" => {
                self.ready.notify_one();
                self.signed(&[])
            }
            _ => self.signed(&[]),
        })
    }

    /// 首行是状态和签名，其后每行一条数据。
    fn signed(&self, lines: &[String]) -> Vec<u8> {
        let mut answer: Vec<&str> = lines.iter().map(String::as_str).collect();
        let head =
            format!("OK-{SIGNED_AT}-{}", self.credentials.response_signature(SIGNED_AT, &answer));
        answer.insert(0, &head);
        answer.join("\n").into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hath_protocol::rpc::parse_response;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn backend_serves_signed_rpc_upstream_and_start_signal() {
        let creds = Credentials::new(7, "abcdefghij0123456789").unwrap();
        let upstream = HashMap::from([("there".into(), "content".into())]);
        let d = Backend::open(creds.clone(), 4001, &[], upstream, b"p12".to_vec()).await.unwrap();
        let rpc = |query: &str| d.reply(&format!("/15/rpc?{query}"));
        let parse =
            |q| parse_response(&String::from_utf8(rpc(q).unwrap()).unwrap(), &creds).unwrap();

        // 签名照真实服务器的算法，客户端认得；设置原样下发，srfetch 指向本机上游。
        assert_eq!(parse("act=client_login&add="), d.settings);
        assert_eq!(parse("act=client_settings"), d.settings);
        assert!(parse("act=still_alive").is_empty());
        assert!(parse("act=server_stat")[0].starts_with("server_time="));
        let asked = creds.rpc_query("srfetch", "1;org;there", 5);
        assert_eq!(parse(&asked), [format!("http://127.0.0.1:{}/up/there", d.port)]);
        assert_eq!(rpc("actkey=server_stat&act=get_cert").unwrap(), b"p12");
        assert_eq!((rpc("actkey=get_cert"), rpc("act=srfetch")), (None, None));
        assert_eq!(d.reply("/16/dl?gid=1").unwrap(), b"NO_PENDING_DOWNLOADS");
        parse("act=client_start");
        timeout(Duration::ZERO, d.ready.notified()).await.unwrap();

        // 经 TCP：上游文件原样发回；请求头没完就断开的不答。
        let hit = async |req: &str| {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, d.port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        assert!(hit("GET /up/there HTTP/1.1\r\n\r\n").await.ends_with("\r\n\r\ncontent"));
        assert_eq!(hit("GET /incomplete").await, "");
    }
}
