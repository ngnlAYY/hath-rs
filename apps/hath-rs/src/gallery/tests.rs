//! Integration tests for Downloader against local mock RPC and source servers.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::fetch::{Fetcher, Local};
use crate::gallery::Downloader;
use crate::rpc::RpcClient;
use crate::rpc::mock::{ID, KEY, http_reply, serve_http, signed_ok};
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use parking_lot::RwLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn downloader(server: SocketAddr, download_dir: &Path) -> Downloader {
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

fn two_page_gallery(first_page: &str) -> String {
    let files =
        format!("\n1 500 org {} jpg first\n2 501 org unknown png second", sha1_hex(first_page));
    let dlhash = sha1_hex(&format!("{KEY}{files}"));
    format!(
        "GID 77\nFILECOUNT 2\nMINXRES org\nDLHASH {dlhash}\nTITLE A \"test\" gallery\nFILELIST{files}\nINFORMATION\nTitle: A test gallery\n"
    )
}

fn target_of(req: &str) -> &str {
    req.split(' ').nth(1).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_queued_gallery_is_downloaded_and_reported_done() {
    let (server, requests) = serve_http(|req, address| {
        let target = target_of(req);
        if target.starts_with("/16/dl?") {
            if target.contains("add=77;org&") {
                http_reply(200, "NO_PENDING_DOWNLOADS")
            } else {
                http_reply(200, two_page_gallery("first page"))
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
    assert_eq!(read("galleryinfo.txt"), "Title: A test gallery\n");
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

async fn queueing(pages: u32, source: SocketAddr) -> SocketAddr {
    let (server, _) = serve_http(move |req, _| {
        let target = target_of(req);
        if target.starts_with("/16/dl?") {
            if target.contains("add=78;org&") {
                http_reply(200, "NO_PENDING_DOWNLOADS")
            } else {
                let files: String = (1..=pages)
                    .map(|p| format!("\n{p} {} org unknown jpg page{p}", 500 + p))
                    .collect();
                let dlhash = sha1_hex(&format!("{KEY}{files}"));
                http_reply(
                    200,
                    format!("GID 78\nFILECOUNT {pages}\nMINXRES org\nDLHASH {dlhash}\nTITLE Many pages\nFILELIST{files}\nINFORMATION\n"),
                )
            }
        } else if target.contains("act=dlfetch&add=78;") {
            http_reply(200, signed_ok(&[&format!("http://{source}/page")]))
        } else {
            http_reply(404, "")
        }
    })
    .await;
    server
}

#[tokio::test(start_paused = true)]
async fn concurrency_limits_for_gallery_downloads() {
    let (source, most) = slow_source(Duration::from_millis(4300)).await;
    let server = queueing(5, source).await;
    let dir = tempfile::tempdir().unwrap();
    downloader(server, dir.path()).run().await;
    let gallery = dir.path().join("Many pages [78]");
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
async fn error_and_fallback_and_already_on_disk_paths() {
    // Forged metadata
    let (server, requests) = serve_http(|req, _| {
        let forged = two_page_gallery("first page").replace("1 500 org", "1 999 org");
        if target_of(req).starts_with("/16/dl?") {
            http_reply(200, forged)
        } else {
            http_reply(404, "")
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    downloader(server, dir.path()).run().await;
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert_eq!(requests.lock().len(), 1);

    // INVALID_REQUEST
    let (server, _) = serve_http(|_, _| http_reply(200, "INVALID_REQUEST")).await;
    downloader(server, dir.path()).run().await;

    // Permanent failure + dlfails reporting + fallback directory + existing on-disk file + bad source URLs
    let queued = AtomicUsize::new(0);
    let (server, requests) = serve_http(move |req, _| {
        let target = target_of(req);
        if target.starts_with("/16/dl?") {
            if queued.fetch_add(1, Ordering::Relaxed) == 0 {
                http_reply(200, two_page_gallery("first page"))
            } else {
                http_reply(200, "NO_PENDING_DOWNLOADS")
            }
        } else if target.contains("act=dlfetch&add=77;2;501;org;1&") {
            http_reply(200, signed_ok(&["ftp://bad-proto.test/x"]))
        } else if target.contains("act=dlfetch&add=77;2;501;org;2&") {
            http_reply(200, signed_ok(&[]))
        } else if target.contains("act=dlfetch&add=77;2;501;org;") {
            http_reply(200, signed_ok(&["http://127.0.0.1:1/missing"]))
        } else {
            http_reply(200, signed_ok(&[]))
        }
    })
    .await;
    let dir2 = tempfile::tempdir().unwrap();
    // Block primary directory name with a regular file so fallback directory "77" is used,
    // and pre-populate first.jpg so `on_disk` skips downloading page 1.
    fs::write(dir2.path().join("A test gallery [77]"), "blocker").unwrap();
    let fallback = dir2.path().join("77");
    fs::create_dir(&fallback).unwrap();
    fs::write(fallback.join("first.jpg"), "first page").unwrap();

    downloader(server, dir2.path()).run().await;
    assert!(!fallback.join("galleryinfo.txt").exists());
    assert!(requests.lock().iter().any(|r| r.contains("act=dlfails&")));
}
