//! 假的 H@H 服务器，只在本机回环上：客户端向它登录、领设置和证书、报到，缓存里没有的文件也
//! 向它取。只答训练用得着的那几样；签名照真的来，客户端验得过。

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use hath_protocol::CLIENT_BUILD;
use hath_protocol::settings::unix_now;
use hath_protocol::sign::Credentials;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::stock::Stock;

/// 下发的限速，给得很宽。本机回环上的访客本来就不受它限（官方客户端也是这样），训练里碰不到它。
const THROTTLE_BYTES: u32 = 2_000_000_000;

/// 下发的缓存上限：比训练用的文件（三十来 MiB）大得多。也不能给得太大：客户端启动时要磁盘上空着
/// 这么多，构建机的临时目录常常只剩几 GiB。
const DISK_LIMIT_BYTES: u64 = 1 << 30;

/// 答复首行里的那个数：真的服务器拿它让每次的签名都不一样，训练用不着变。
const SIGNED_AT: i32 = 1;

/// 请求头最多读这么多字节。
const MAX_HEAD: usize = 16 * 1024;

/// 开着的假服务器。
pub(crate) struct Backend {
    desk: Arc<Desk>,
}

/// 答复请求要用的东西。
struct Desk {
    credentials: Credentials,
    /// 假服务器自己的端口。
    port: u16,
    /// 登录时下发的设置。
    settings: Vec<String>,
    p12: Vec<u8>,
    stock: Stock,
    /// 客户端报到说它开张了。
    started: Notify,
}

impl Backend {
    /// 开一台只认 credentials 的假服务器。它告诉客户端在 client_port 上提供服务、手里该有 stock
    /// 这些文件，发给客户端的证书是 p12。
    pub(crate) async fn open(
        credentials: Credentials,
        client_port: u16,
        stock: Stock,
        p12: Vec<u8>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let settings = vec![
            "rpc_server_ip=127.0.0.1".to_owned(),
            format!("rpc_server_port={port}"),
            "host=127.0.0.1".to_owned(),
            format!("port={client_port}"),
            format!("throttle_bytes={THROTTLE_BYTES}"),
            format!("disklimit_bytes={DISK_LIMIT_BYTES}"),
            "diskremaining_bytes=0".to_owned(),
            format!("static_ranges={}", stock.static_ranges()),
        ];
        let desk =
            Arc::new(Desk { credentials, port, settings, p12, stock, started: Notify::new() });
        tokio::spawn(serve(listener, Arc::clone(&desk)));
        Ok(Self { desk })
    }

    /// 假服务器的端口。
    pub(crate) fn port(&self) -> u16 {
        self.desk.port
    }

    /// 等到客户端来报到说它开张了。
    pub(crate) async fn started(&self) {
        self.desk.started.notified().await;
    }
}

/// 来一条连接，答一个请求。
async fn serve(listener: TcpListener, desk: Arc<Desk>) {
    loop {
        let socket = match listener.accept().await {
            Ok((socket, _)) => socket,
            Err(error) => {
                eprintln!("hath-train: the backend cannot accept connections: {error}");
                return;
            }
        };
        let desk = Arc::clone(&desk);
        tokio::spawn(async move {
            if let Err(error) = desk.answer(socket).await {
                eprintln!("hath-train: the backend could not answer a request: {error}");
            }
        });
    }
}

impl Desk {
    /// 读完 socket 上那个请求的头，答复它，然后关上连接。
    async fn answer(&self, mut socket: TcpStream) -> io::Result<()> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut buffer = [0; 1024];
            let read = socket.read(&mut buffer).await?;
            if read == 0 || head.len() > MAX_HEAD {
                return Err(io::Error::other("a request head without an end"));
            }
            head.extend_from_slice(&buffer[..read]);
        }
        let head = String::from_utf8_lossy(&head);
        let target = head.split(' ').nth(1).unwrap_or_default();
        let (status, body) = match self.reply(target) {
            Some(body) => ("200 OK", body),
            None => ("404 Not Found", Vec::new()),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await?;
        socket.write_all(&body).await?;
        socket.shutdown().await
    }

    /// 对 target 的答复；这里没有这样东西的话是 None。
    fn reply(&self, target: &str) -> Option<Vec<u8>> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if let Some(fileid) = path.strip_prefix("/up/") {
            return self.stock.upstream.get(fileid).map(|content| content.clone().into_bytes());
        }
        // 画廊下载器来问有没有活：没有
        if path == "/16/dl" {
            return Some(b"NO_PENDING_DOWNLOADS".to_vec());
        }
        let field = |name| {
            let mut fields = query.split('&').filter_map(|field| field.split_once('='));
            fields.find(|&(key, _)| key == name).map(|(_, value)| value)
        };
        Some(match field("act")? {
            "server_stat" => self.signed(&[
                format!("server_time={}", unix_now()),
                format!("min_client_build={CLIENT_BUILD}"),
                format!("cur_client_build={CLIENT_BUILD}"),
            ]),
            "client_login" | "client_settings" => self.signed(&self.settings),
            "get_cert" => self.p12.clone(),
            // 缓存里没有的文件到哪里取：问的是 {fileindex};{xres};{fileid}，答的是这里的地址
            "srfetch" => {
                let fileid = field("add")?.rsplit(';').next()?;
                self.signed(&[format!("http://127.0.0.1:{}/up/{fileid}", self.port)])
            }
            "client_start" => {
                self.started.notify_one();
                self.signed(&[])
            }
            // 其余的（报到、告别……）答一声好就行
            _ => self.signed(&[]),
        })
    }

    /// 服务器签了名的成功答复，数据行是 lines。
    fn signed(&self, lines: &[String]) -> Vec<u8> {
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let signature = self.credentials.response_signature(SIGNED_AT, &lines);
        let mut answer = format!("OK-{SIGNED_AT}-{signature}");
        for line in lines {
            answer.push('\n');
            answer.push_str(line);
        }
        answer.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use hath_protocol::rpc::parse_response;
    use tokio::time::timeout;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    fn desk() -> Desk {
        let upstream = HashMap::from([("there".to_owned(), "content".to_owned())]);
        Desk {
            credentials: Credentials::new(7, KEY).unwrap(),
            port: 4000,
            settings: vec!["host=127.0.0.1".to_owned(), "port=4001".to_owned()],
            p12: b"p12".to_vec(),
            stock: Stock { files: Vec::new(), upstream },
            started: Notify::new(),
        }
    }

    /// 客户端验过签名之后，从对 target 的答复里读到的数据行。
    fn lines(desk: &Desk, target: &str) -> Vec<String> {
        let answer = String::from_utf8(desk.reply(target).unwrap()).unwrap();
        parse_response(&answer, &desk.credentials).unwrap()
    }

    #[test]
    fn answers_carry_a_signature_the_client_accepts() {
        let desk = desk();

        assert_eq!(lines(&desk, "/15/rpc?act=client_login&add="), desk.settings);
        assert_eq!(lines(&desk, "/15/rpc?act=client_settings&add="), desk.settings);
        assert!(lines(&desk, "/15/rpc?act=still_alive&add=").is_empty());
        let stat = lines(&desk, "/15/rpc?clientbuild=1&act=server_stat&add=");
        assert!(stat[0].starts_with("server_time="), "{stat:?}");
    }

    #[test]
    fn a_file_the_client_lacks_is_to_be_fetched_from_the_backend_itself() {
        let desk = desk();

        // 客户端真问起来就是这样问的
        let asked = desk.credentials.rpc_query("srfetch", "1;org;there", 5);
        assert_eq!(lines(&desk, &format!("/15/rpc?{asked}")), ["http://127.0.0.1:4000/up/there"]);
        assert_eq!(desk.reply("/up/there").unwrap(), b"content");
        assert_eq!(desk.reply("/up/elsewhere"), None);
    }

    #[test]
    fn the_certificate_and_the_idle_downloader_are_answered_unsigned() {
        let desk = desk();

        assert_eq!(desk.reply("/15/rpc?act=get_cert&add=").unwrap(), b"p12");
        assert_eq!(desk.reply("/16/dl?gid=1").unwrap(), b"NO_PENDING_DOWNLOADS");
        // 问的是什么只看 act 这一项，名字沾边的不算
        let near = "/15/rpc?actkey=server_stat&react=server_stat&act=get_cert";
        assert_eq!(desk.reply(near).unwrap(), b"p12");
        assert_eq!(desk.reply("/15/rpc?actkey=get_cert"), None);
    }

    #[tokio::test]
    async fn the_client_starting_is_noticed_once_it_reports_in() {
        let desk = desk();
        assert!(lines(&desk, "/15/rpc?act=client_start&add=").is_empty());

        // 报到在先、等在后也等得到
        timeout(Duration::from_secs(5), desk.started.notified()).await.unwrap();
    }
}
