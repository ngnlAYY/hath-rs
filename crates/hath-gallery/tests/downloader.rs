//! Downloader 面对一台本机上的假服务器时的行为。这台服务器既当 RPC 服务器，又当文件的来源，
//! 所以 RpcClient 不会去连真实的服务器。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hath_fetch::{Fetcher, Local};
use hath_gallery::Downloader;
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use hath_rpc::RpcClient;
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ID: u32 = 12345;
const KEY: &str = "abcdefghij0123456789";

/// 假服务器收到的请求行，按到达的先后排列。
type Requests = Arc<Mutex<Vec<String>>>;

/// 服务器签名的成功答复，数据行是 lines。
fn signed(lines: &[&str]) -> Vec<u8> {
    let data: String = lines.iter().map(|line| format!("\n{line}")).collect();
    format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}"))).into_bytes()
}

/// 启动假服务器；respond 根据请求的地址和自己的地址给出状态码和响应体。
async fn serve(
    respond: impl Fn(&str, SocketAddr) -> (u16, Vec<u8>) + Send + 'static,
) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0, "request ended before its headers did");
                head.extend_from_slice(&buffer[..read]);
            }
            let head = String::from_utf8(head).unwrap();
            let target = head.split(' ').nth(1).unwrap().to_owned();
            let (status, body) = respond(&target, address);
            seen.lock().push(target);
            let mut response =
                format!("HTTP/1.1 {status} Fake\r\nContent-Length: {}\r\n\r\n", body.len())
                    .into_bytes();
            response.extend_from_slice(&body);
            socket.write_all(&response).await.unwrap();
        }
    });
    (address, requests)
}

/// 一个把假服务器当作唯一 RPC 服务器的下载器，往 download_dir 里下载。
fn downloader(server: SocketAddr, download_dir: &std::path::Path) -> Downloader {
    let mut settings = Settings::default();
    settings.apply("rpc_server_ip", &server.ip().to_string()).unwrap();
    settings.apply("rpc_server_port", &server.port().to_string()).unwrap();
    settings.apply("skip_free_space_check", "true").unwrap();
    let settings = Arc::new(RwLock::new(settings));
    let credentials = Credentials::new(ID, KEY).unwrap();
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    Downloader {
        credentials: credentials.clone(),
        settings: settings.clone(),
        rpc: Arc::new(RpcClient::new(credentials, settings, fetcher.clone())),
        fetcher,
        download_dir: download_dir.to_owned(),
        metrics: Arc::default(),
    }
}

/// 一个两页的画廊的元数据；第一页的内容有哈希可以核对，第二页没有。
fn two_page_gallery(first_page: &str) -> String {
    let files =
        format!("\n1 500 org {} jpg first\n2 501 org unknown png second", sha1_hex(first_page));
    let dlhash = sha1_hex(&format!("{KEY}{files}"));
    format!(
        "GID 77\nFILECOUNT 2\nMINXRES org\nDLHASH {dlhash}\nTITLE A \"test\" gallery\nFILELIST{files}\nINFORMATION\nTitle: A test gallery\n"
    )
}

#[tokio::test]
async fn a_queued_gallery_is_downloaded_and_reported_done() {
    let (server, requests) = serve(|target, address| {
        let body = if target.starts_with("/16/dl?") {
            // 队列里只有一个画廊：报告它处理完了之后，就没有下一个了
            if target.contains("add=77;org&") {
                b"NO_PENDING_DOWNLOADS".to_vec()
            } else {
                two_page_gallery("first page").into_bytes()
            }
        } else if target.contains("act=dlfetch&add=77;1;500;org;1&") {
            signed(&[&format!("http://{address}/files/first")])
        } else if target.contains("act=dlfetch&add=77;2;501;org;1&") {
            signed(&[&format!("http://{address}/files/second")])
        } else if target == "/files/first" {
            b"first page".to_vec()
        } else if target == "/files/second" {
            b"second page".to_vec()
        } else {
            return (404, Vec::new());
        };
        (200, body)
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let started = Instant::now();

    downloader(server, dir.path()).run().await;

    // 向服务器要第二页的来源之前，歇了一秒
    assert!(started.elapsed() >= Duration::from_secs(1));
    let gallery = dir.path().join("A test gallery [77]");
    let read = |name: &str| fs::read_to_string(gallery.join(name)).unwrap();
    assert_eq!(read("first.jpg"), "first page");
    assert_eq!(read("second.png"), "second page");
    assert_eq!(read("galleryinfo.txt"), "Title: A test gallery\n");
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 3);

    let requests = requests.lock();
    assert!(requests[0].starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=&"));
    let last = requests.last().unwrap();
    assert!(last.starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=77;org&"));
}

/// 一台慢吞吞的文件来源：每个请求都压上 hold 这么久才给。返回它的地址，和它手上同时压着的
/// 请求最多有过几个。
async fn slow_source(hold: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (held, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let peak = most.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (held, peak) = (held.clone(), peak.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                peak.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(hold).await;
                held.fetch_sub(1, Ordering::SeqCst);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage")
                    .await
                    .unwrap();
            });
        }
    });
    (address, most)
}

/// 一台假的 RPC 服务器：队列里只有一个 pages 页的画廊，哪一页都要从 source 取，都没有哈希
/// 可以核对。
async fn queueing(pages: u32, source: SocketAddr) -> SocketAddr {
    let (server, _) = serve(move |target, _| {
        let body = if target.starts_with("/16/dl?") {
            if target.contains("add=78;org&") {
                b"NO_PENDING_DOWNLOADS".to_vec()
            } else {
                let files: String = (1..=pages)
                    .map(|page| format!("\n{page} {} org unknown jpg page{page}", 500 + page))
                    .collect();
                let dlhash = sha1_hex(&format!("{KEY}{files}"));
                format!(
                    "GID 78\nFILECOUNT {pages}\nMINXRES org\nDLHASH {dlhash}\nTITLE Many pages\nFILELIST{files}\nINFORMATION\n"
                )
                .into_bytes()
            }
        } else if target.contains("act=dlfetch&add=78;") {
            signed(&[&format!("http://{source}/page")])
        } else {
            return (404, Vec::new());
        };
        (200, body)
    })
    .await;
    server
}

#[tokio::test]
async fn up_to_four_files_of_a_gallery_are_downloaded_at_once() {
    // 每秒向服务器要一个来源：第五个文件轮到的时候，头四个都还压在来源手上
    let (source, most) = slow_source(Duration::from_millis(4300)).await;
    let server = queueing(5, source).await;
    let dir = tempfile::tempdir().unwrap();

    downloader(server, dir.path()).run().await;

    let gallery = dir.path().join("Many pages [78]");
    // 五页，加上说明文字
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 6);
    assert_eq!(fs::read_to_string(gallery.join("page5.jpg")).unwrap(), "page");
    assert_eq!(most.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn under_a_speed_limit_the_files_are_downloaded_one_at_a_time() {
    let (source, most) = slow_source(Duration::from_millis(1500)).await;
    let server = queueing(2, source).await;
    let dir = tempfile::tempdir().unwrap();
    let downloader = downloader(server, dir.path());
    downloader.settings.write().apply("throttle_bytes", "1000000000").unwrap();

    downloader.run().await;

    assert_eq!(fs::read_dir(dir.path().join("Many pages [78]")).unwrap().count(), 3);
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_gallery_with_a_forged_file_list_is_not_downloaded() {
    let (server, requests) = serve(|target, _| {
        let forged = two_page_gallery("first page").replace("1 500 org", "1 999 org");
        if target.starts_with("/16/dl?") { (200, forged.into_bytes()) } else { (404, Vec::new()) }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();

    downloader(server, dir.path()).run().await;

    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert_eq!(requests.lock().len(), 1);
}
