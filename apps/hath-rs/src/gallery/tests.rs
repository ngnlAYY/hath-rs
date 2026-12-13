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
use crate::rpc::mock::{ID, KEY, http_reply, serve_http, signed_ok};
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use parking_lot::RwLock;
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

/// files 是以换行开头的文件清单行。
fn gallery_meta(gid: u32, title: &str, files: &str) -> String {
    let (count, dlhash) = (files.matches('\n').count(), sha1_hex(&format!("{KEY}{files}")));
    format!(
        "GID {gid}\nFILECOUNT {count}\nMINXRES org\nDLHASH {dlhash}\nTITLE {title}\nFILELIST{files}\nINFORMATION\nTitle: info\n"
    )
}

fn two_page_gallery() -> String {
    let files =
        format!("\n1 500 org {} jpg first\n2 501 org unknown png second", sha1_hex("first page"));
    gallery_meta(77, "A \"test\" gallery", &files)
}

fn target_of(req: &str) -> &str {
    req.split(' ').nth(1).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_queued_gallery_is_downloaded_and_reported_done() {
    let _logs = enable_logs();
    let (server, requests) = serve_http(|req, address| {
        let target = target_of(req);
        if target.starts_with("/16/dl?") {
            if target.contains("add=77;org&") {
                http_reply(200, "NO_PENDING_DOWNLOADS")
            } else {
                http_reply(200, two_page_gallery())
            }
        } else if target.contains("act=dlfetch&add=77;1;500;org;1&") {
            http_reply(200, signed_ok(&[&format!("http://{address}/files/first")]))
        } else if target.contains("act=dlfetch&add=77;2;501;org;1&") {
            http_reply(200, signed_ok(&[&format!("http://{address}/files/second")]))
        } else if target == "/files/first" {
            http_reply(200, "first page")
        } else if target == "/files/second" {
            http_reply(200, "second page")
        } else {
            http_reply(404, "")
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let started = tokio::time::Instant::now();

    downloader(server, dir.path()).run().await;

    assert!(started.elapsed() >= Duration::from_secs(1));
    let gallery = dir.path().join("A test gallery [77]");
    let read = |name: &str| fs::read_to_string(gallery.join(name)).unwrap();
    assert_eq!(read("first.jpg"), "first page");
    assert_eq!(read("second.png"), "second page");
    assert_eq!(read("galleryinfo.txt"), "Title: info\n");
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 3);

    let reqs = requests.lock();
    assert!(target_of(&reqs[0]).starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=&"));
    assert!(
        target_of(reqs.last().unwrap())
            .starts_with("/16/dl?clientbuild=181&act=fetchqueue&add=77;org&")
    );
}

async fn slow_source(hold: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (held, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let peak = most.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let (held, peak) = (held.clone(), peak.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                peak.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(hold).await;
                held.fetch_sub(1, Ordering::SeqCst);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage").await;
            });
        }
    });
    (address, most)
}

/// 先排一个 gid 78 的画廊，其每一页都指向 source，之后队列为空。
async fn queueing(pages: u32, source: SocketAddr) -> SocketAddr {
    let files: String =
        (1..=pages).map(|p| format!("\n{p} {} org unknown jpg page{p}", 500 + p)).collect();
    let meta = gallery_meta(78, "Many pages", &files);
    let (server, _) = serve_http(move |req, _| match target_of(req) {
        target if target.starts_with("/16/dl?") && target.contains("add=78;org&") => {
            http_reply(200, "NO_PENDING_DOWNLOADS")
        }
        target if target.starts_with("/16/dl?") => http_reply(200, &meta),
        target if target.contains("act=dlfetch&add=78;") => {
            http_reply(200, signed_ok(&[&format!("http://{source}/page")]))
        }
        _ => http_reply(404, ""),
    })
    .await;
    server
}

#[tokio::test(start_paused = true)]
async fn concurrency_limits_for_gallery_downloads() {
    let _logs = enable_logs();
    let (source, most) = slow_source(Duration::from_millis(4300)).await;
    let server = queueing(5, source).await;
    let dir = tempfile::tempdir().unwrap();
    // galleryinfo.txt 的位置被目录占着，写不进去，但下载本身照常完成。
    let gallery = dir.path().join("Many pages [78]");
    fs::create_dir_all(gallery.join("galleryinfo.txt")).unwrap();
    downloader(server, dir.path()).run().await;
    assert_eq!(fs::read_dir(&gallery).unwrap().count(), 6);
    assert_eq!(fs::read_to_string(gallery.join("page5.jpg")).unwrap(), "page");
    assert_eq!(most.load(Ordering::SeqCst), 4);

    let (source, most) = slow_source(Duration::from_millis(1500)).await;
    let server = queueing(2, source).await;
    let dir2 = tempfile::tempdir().unwrap();
    let dl = downloader(server, dir2.path());
    dl.settings.write().apply("throttle_bytes", "1000000000").unwrap();
    dl.run().await;
    assert_eq!(fs::read_dir(dir2.path().join("Many pages [78]")).unwrap().count(), 3);
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_queue_answer_that_cannot_be_used_ends_the_run() {
    let _logs = enable_logs();
    let forged = two_page_gallery().replace("1 500 org", "1 999 org");
    let slash = gallery_meta(79, "a/b", "\n1 1 org unknown jpg a");
    // 画廊目录和备用目录的名字都被普通文件占着，哪个都建不出来。
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("A test gallery [77]"), "blocker").unwrap();
    fs::write(dir.path().join("77"), "blocker").unwrap();

    for answer in [forged, "INVALID_REQUEST".to_owned(), slash, two_page_gallery()] {
        let (server, requests) = serve_http(move |_, _| http_reply(200, &answer)).await;
        downloader(server, dir.path()).run().await;
        assert_eq!(requests.lock().len(), 1);
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);

    // 排队的请求本身失败：没有任何服务器在听。
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    downloader(dead, dir.path()).run().await;
}

#[tokio::test(start_paused = true)]
async fn failed_pages_are_retried_reported_and_existing_files_kept() {
    let _logs = enable_logs();
    let queued = AtomicUsize::new(0);
    let (server, requests) = serve_http(move |req, _| {
        let target = target_of(req);
        if target.starts_with("/16/dl?") {
            if queued.fetch_add(1, Ordering::Relaxed) == 0 {
                http_reply(200, two_page_gallery())
            } else {
                http_reply(200, "NO_PENDING_DOWNLOADS")
            }
        } else if target.contains("act=dlfetch&add=77;2;501;org;1&") {
            http_reply(200, signed_ok(&["ftp://bad-proto.test/x"]))
        } else if target.contains("act=dlfetch&add=77;2;501;org;2&") {
            http_reply(200, signed_ok(&[]))
        } else if target.contains("act=dlfetch&add=77;2;501;org;3&") {
            http_reply(200, "REJECTED")
        } else if target.contains("act=dlfetch&add=77;2;501;org;") {
            http_reply(200, signed_ok(&["http://127.0.0.1:1/missing"]))
        } else {
            http_reply(200, signed_ok(&[]))
        }
    })
    .await;
    // 画廊目录名被普通文件占着，只能用备用的 "77"；第一页早已在盘上，不会再下载。
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("A test gallery [77]"), "blocker").unwrap();
    let fallback = dir.path().join("77");
    fs::create_dir(&fallback).unwrap();
    fs::write(fallback.join("first.jpg"), "first page").unwrap();

    downloader(server, dir.path()).run().await;

    assert!(!fallback.join("galleryinfo.txt").exists());
    let reqs = requests.lock();
    assert!(reqs.iter().any(|r| target_of(r).contains("act=dlfails&add=127.0.0.1-501-org&")));
    assert!(!reqs.iter().any(|r| r.contains("add=77;1;500")));
}
