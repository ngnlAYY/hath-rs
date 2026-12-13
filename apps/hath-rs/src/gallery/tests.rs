//! Integration tests for Downloader against local mock RPC and source servers.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::fetch::{Fetcher, Local};
use crate::gallery::Downloader;
use crate::gallery::meta::GalleryFile;
use crate::rpc::RpcClient;
use crate::rpc::mock::{ID, KEY, Requests, closed_addr, http_reply, serve_http, signed_ok};
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 让日志宏真的执行（默认没有订阅者，宏里的分支不会跑到），输出丢弃。
/// 测试的运行时只用本线程，所以只对本线程设订阅者就够了。
pub(super) fn enable_logs() -> tracing::subscriber::DefaultGuard {
    let logs = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE);
    tracing::subscriber::set_default(logs.with_writer(std::io::sink).finish())
}

pub(super) fn file(name: &str, sha1: Option<String>) -> GalleryFile {
    GalleryFile { page: 7, fileindex: 1, xres: "org".to_owned(), sha1, filename: name.to_owned() }
}

pub(super) fn downloader(server: SocketAddr, download_dir: &Path) -> Downloader {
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

/// gid 号画廊的元数据；files 是以换行开头的文件清单行。标题里带着要清理掉的字符，
/// 清理后是 "A test gallery"。
pub(super) fn gallery_meta(gid: u32, files: &str) -> String {
    let (count, dlhash) = (files.matches('\n').count(), sha1_hex(&format!("{KEY}{files}")));
    format!(
        "GID {gid}\nFILECOUNT {count}\nMINXRES org\nDLHASH {dlhash}\nTITLE  A \"test\":|  gallery? \nFILELIST{files}\n\nINFORMATION\nTitle: info\n"
    )
}

/// 第 p 页是 page{p}.jpg、编号 500 + p 的画廊。
fn pages(gid: u32, count: u32) -> String {
    let files: String =
        (1..=count).map(|p| format!("\n{p} {} org unknown jpg page{p}", 500 + p)).collect();
    gallery_meta(gid, &files)
}

/// 假的 RPC 服务器：fetchqueue 依次答 queue 里的话，答完了就说没有了；别的请求的回答由 other 给。
async fn rpc(
    queue: Vec<String>,
    other: impl Fn(&str) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, Requests) {
    let queue = Mutex::new(queue.into_iter());
    serve_http(move |req, _| {
        let target = req.split(' ').nth(1).unwrap();
        if !target.starts_with("/16/dl?") {
            return http_reply(200, other(target));
        }
        http_reply(200, queue.lock().next().unwrap_or_else(|| "NO_PENDING_DOWNLOADS".to_owned()))
    })
    .await
}

/// 文件源：对每个请求先发响应头和半截正文，吊上 hold 再发完。peak 是同时吊着的最多几个。
pub(super) async fn slow_source(hold: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (held, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let most = peak.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (held, peak) = (held.clone(), peak.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                peak.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npa").await;
                tokio::time::sleep(hold).await;
                held.fetch_sub(1, Ordering::SeqCst);
                let _ = socket.write_all(b"ge").await;
            });
        }
    });
    (address, most)
}

#[tokio::test(start_paused = true)]
async fn galleries_download_at_the_allowed_pace() {
    let _logs = enable_logs();
    let dir = tempfile::tempdir().unwrap();
    let (source, peak) = slow_source(Duration::from_millis(3500)).await;
    let link = move |_: &str| signed_ok(&[&format!("http://{source}/")]);
    let (server, requests) = rpc(vec![pages(78, 5)], link).await;
    let dl = downloader(server, dir.path());
    // 关了画廊下载的限速，设了限速也照样四个一起下。
    assert!(
        dl.settings.write().update(["throttle_bytes=1000", "disable_download_bwm=true"]).is_empty()
    );
    let started = tokio::time::Instant::now();
    dl.run().await;
    // 第五页要等第一页让出名额，再等满与第四页之间的 1 秒，所以 4 + 3.5 秒之前完不了。
    assert!(started.elapsed() >= Duration::from_millis(7500));
    assert_eq!(peak.load(Ordering::SeqCst), 4);
    let gallery = dir.path().join("A test gallery [78]");
    assert_eq!(fs::read_to_string(gallery.join("page5.jpg")).unwrap(), "page");
    assert_eq!(fs::read_to_string(gallery.join("galleryinfo.txt")).unwrap(), "Title: info\n");
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 6);
    let targets: Vec<_> =
        requests.lock().iter().map(|r| r.split(' ').nth(1).unwrap().to_owned()).collect();
    assert!(targets[0].starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=&"));
    assert!(
        targets.last().unwrap().starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=78;org&")
    );

    // 限速时一次只下一页；galleryinfo.txt 的位置被目录占着，写不进去，但下载本身照常完成。
    let (source, peak) = slow_source(Duration::from_millis(1500)).await;
    let link = move |_: &str| signed_ok(&[&format!("http://{source}/")]);
    let dl = downloader(rpc(vec![pages(79, 2)], link).await.0, dir.path());
    dl.settings.write().apply("throttle_bytes", "1000000000").unwrap();
    let gallery = dir.path().join("A test gallery [79]");
    fs::create_dir_all(gallery.join("galleryinfo.txt")).unwrap();
    dl.run().await;
    assert_eq!(peak.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 3);
}

#[tokio::test(start_paused = true)]
async fn unusable_answers_and_a_full_disk_download_nothing() {
    let _logs = enable_logs();
    let forged = pages(77, 2).replace("1 501 org", "1 999 org");
    let slash = pages(80, 1).replace("gallery?", "a/b");
    let queue = vec![forged, "INVALID_REQUEST".to_owned(), slash, pages(77, 2), pages(81, 1)];
    let (server, requests) = rpc(queue, |_| Vec::new()).await;
    // 画廊目录和备用目录的名字都被普通文件占着，哪个都建不出来。
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("A test gallery [77]"), "blocker").unwrap();
    fs::write(dir.path().join("77"), "blocker").unwrap();
    for _ in 0..4 {
        downloader(server, dir.path()).run().await;
    }
    assert_eq!(requests.lock().len(), 4);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);

    // 盘上剩的空间不到下限就不下载，等着腾出空间。
    let dl = downloader(server, dir.path());
    dl.settings.write().skip_free_space_check = false;
    dl.settings.write().disk_remaining_bytes = u64::MAX;
    dl.run().await;
    assert_eq!(fs::read_dir(dir.path().join("A test gallery [81]")).unwrap().count(), 0);
    assert!(!requests.lock().iter().any(|r| r.contains("act=dlfetch")));
    // 排队的请求本身失败：没有任何服务器在听。
    downloader(closed_addr(), dir.path()).run().await;
}

#[tokio::test(start_paused = true)]
async fn failed_pages_are_retried_reported_and_existing_files_kept() {
    let _logs = enable_logs();
    let dead = closed_addr();
    let (server, requests) = rpc(vec![pages(77, 2)], move |target| match target {
        t if t.contains(";2;502;org;1&") => signed_ok(&["ftp://bad-proto.test/x"]),
        t if t.contains(";2;502;org;2&") => signed_ok(&[]),
        t if t.contains(";2;502;org;3&") || t.contains("act=dlfails") => b"REJECTED".to_vec(),
        _ => signed_ok(&[&format!("http://{dead}/missing")]),
    })
    .await;
    // 画廊目录名被普通文件占着，只能用备用的 "77"；第一页早已在盘上，不会再下载。
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("A test gallery [77]"), "blocker").unwrap();
    fs::create_dir(dir.path().join("77")).unwrap();
    fs::write(dir.path().join("77/page1.jpg"), "first page").unwrap();

    downloader(server, dir.path()).run().await;

    assert!(!dir.path().join("77/galleryinfo.txt").exists());
    let reqs = requests.lock();
    assert!(reqs.iter().any(|r| r.contains("act=dlfails&add=127.0.0.1-502-org&")));
    assert!(!reqs.iter().any(|r| r.contains(";1;501;")));
}
