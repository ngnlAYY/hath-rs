//! Single gallery file transfer, SHA-1 verification, atomic rename, and on-disk check.

use std::error::Error;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fetch::{FetchError, Fetcher, Limits};
use crate::gallery::meta::GalleryFile;
use crate::metrics::Metrics;
use crate::throttle::Throttle;
use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(300) };
const FETCH_ATTEMPTS: u32 = 3;
const CONCURRENT_DOWNLOADS: usize = 4;
const PARTIAL_SUFFIX: &str = ".part";

type Failure = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
pub(super) struct Transfers {
    settings: Arc<RwLock<Settings>>,
    fetcher: Arc<Fetcher>,
    metrics: Arc<Metrics>,
    throttle: Option<Arc<Throttle>>,
    #[cfg(test)]
    on_chunk: Option<Arc<tokio::sync::Notify>>,
}

impl Transfers {
    pub(super) fn new(
        settings: Arc<RwLock<Settings>>,
        fetcher: Arc<Fetcher>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let rate = {
            let settings = settings.read();
            if settings.disable_download_bwm { 0 } else { settings.throttle_bytes }
        };
        Self {
            settings,
            fetcher,
            metrics,
            throttle: Throttle::new(rate).map(Arc::new),
            #[cfg(test)]
            on_chunk: None,
        }
    }

    pub(super) fn concurrency(&self) -> usize {
        if self.throttle.is_some() { 1 } else { CONCURRENT_DOWNLOADS }
    }

    pub(super) async fn download(
        &self,
        gid: u32,
        dir: &Path,
        file: &GalleryFile,
        source: &str,
        via_proxy: bool,
    ) -> bool {
        let page = file.page;
        let path = dir.join(&file.filename);
        let partial = Partial(dir.join(format!("{page}{PARTIAL_SUFFIX}")));
        let started = Instant::now();
        let Some(actual) = self.fetch(source, &partial.0, via_proxy).await else {
            return false;
        };
        if file.sha1.as_ref().is_some_and(|expected| *expected != actual) {
            debug!("GalleryDownloader: Corrupted download for page={page}, forcing retry");
            return false;
        }
        if let Err(error) = tokio::fs::rename(&partial.0, &path).await {
            warn!("GalleryDownloader: Could not move {} into place: {error}", partial.0.display());
            return false;
        }
        self.metrics.gallery_file_downloaded(started.elapsed());
        info!("GalleryDownloader: Finished downloading gid={gid} page={page}: {}", file.filename);
        true
    }

    async fn fetch(&self, source: &str, path: &Path, via_proxy: bool) -> Option<String> {
        for attempt in 1..=FETCH_ATTEMPTS {
            match self.fetch_once(source, path, via_proxy && attempt < FETCH_ATTEMPTS).await {
                Ok(digest) => return Some(digest),
                Err(failure) => {
                    warn!(
                        "GalleryDownloader: Download failed (attempt {attempt} of {FETCH_ATTEMPTS}): {failure}"
                    );
                    if failure.downcast_ref::<FetchError>().is_some_and(|e| e.status() == Some(404))
                    {
                        break;
                    }
                }
            }
        }
        None
    }

    async fn fetch_once(
        &self,
        source: &str,
        path: &Path,
        via_proxy: bool,
    ) -> Result<String, Failure> {
        let disk = |error: io::Error| format!("could not write the file: {error}");
        let limit = self.settings.read().max_allowed_filesize;
        let mut incoming = self.fetcher.get(source, &[], LIMITS, via_proxy).await?;
        if incoming.length() > limit {
            let length = incoming.length();
            return Err(format!(
                "the reported length {length} exceeds the maximum allowed file size"
            )
            .into());
        }
        let mut output = tokio::fs::File::create(path).await.map_err(disk)?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        while let Some(chunk) = incoming.chunk().await? {
            output.write_all(&chunk).await.map_err(disk)?;
            #[cfg(test)]
            if let Some(notify) = &self.on_chunk {
                notify.notify_waiters();
            }
            digest.update(&chunk);
            self.metrics.gallery_bytes(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if let Some(throttle) = &self.throttle {
                throttle.acquire(chunk.len()).await;
            }
        }
        output.flush().await.map_err(disk)?;
        output.sync_all().await.map_err(disk)?;
        Ok(hex::encode(digest.finish()))
    }
}

struct Partial(PathBuf);

impl Drop for Partial {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

pub(super) async fn on_disk(dir: &Path, file: &GalleryFile) -> bool {
    let path = dir.join(&file.filename);
    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let intact = metadata.len() > 0
        && match &file.sha1 {
            Some(expected) => sha1_of(path.clone()).await.as_ref() == Some(expected),
            None => true,
        };
    if !intact {
        remove(&path);
    }
    intact
}

async fn sha1_of(path: PathBuf) -> Option<String> {
    let hashing = tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(path)?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
        }
        io::Result::Ok(hex::encode(digest.finish()))
    });
    hashing.await.ok()?.ok()
}

/// 文件本来就不在不算出错。
fn remove(path: &Path) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        warn!("GalleryDownloader: Could not delete {}: {error}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::fetch::Local;
    use crate::gallery::tests::{enable_logs, file};
    use crate::rpc::mock::{http_reply, serve_http};
    use hath_protocol::sign::sha1_hex;

    fn make_transfers(proxy: Option<&str>, settings: &Arc<RwLock<Settings>>) -> Transfers {
        let fetcher = Fetcher::new(proxy, Local::default()).unwrap();
        Transfers::new(settings.clone(), Arc::new(fetcher), Arc::default())
    }

    async fn download(
        transfers: &Transfers,
        dir: &Path,
        name: &str,
        sha1: Option<String>,
        url: &str,
    ) -> bool {
        transfers.download(1, dir, &file(name, sha1), url, false).await
    }

    #[tokio::test]
    async fn retries_through_the_proxy_then_directly() {
        let (source, _) = serve_http(|_, _| http_reply(200, "page")).await;
        let (proxy, proxy_reqs) = serve_http(|_, _| http_reply(502, "")).await;
        let dir = tempfile::tempdir().unwrap();
        let transfers = make_transfers(Some(&format!("http://{proxy}")), &Arc::default());
        let path = dir.path().join("page");
        let digest = transfers.fetch(&format!("http://{source}/page"), &path, true).await;
        assert_eq!(digest, Some(sha1_hex("page")));
        assert_eq!(proxy_reqs.lock().len(), 2);
    }

    #[tokio::test]
    async fn download_outcomes_and_their_log_lines() {
        let _logs = enable_logs();
        let (source, _) = serve_http(|_, _| http_reply(200, "page")).await;
        let url = format!("http://{source}/p");
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        let settings = Arc::new(RwLock::new(settings));
        let transfers = make_transfers(None, &settings);
        let sha1 = Some(sha1_hex("page"));

        // 文件名取到 250 个字符的上限也能落盘。
        let long = format!("{}.jpg", "a".repeat(250));
        assert!(download(&transfers, dir.path(), &long, sha1.clone(), &url).await);
        assert_eq!(std::fs::read_to_string(dir.path().join(&long)).unwrap(), "page");

        assert!(!download(&transfers, dir.path(), "bad.jpg", Some(sha1_hex("other")), &url).await);
        assert!(!dir.path().join("bad.jpg").exists());

        // 目标位置被非空目录占着，改名不成。
        std::fs::create_dir_all(dir.path().join("taken.jpg/inner")).unwrap();
        assert!(!download(&transfers, dir.path(), "taken.jpg", None, &url).await);

        // 404 只试一次。
        let (not_found, reqs) = serve_http(|_, _| http_reply(404, "")).await;
        let missing = format!("http://{not_found}/p");
        assert!(!download(&transfers, dir.path(), "nf.jpg", None, &missing).await);
        assert_eq!(reqs.lock().len(), 1);

        // 目录不存在，建不出文件；三次都失败。
        let gone = dir.path().join("gone");
        assert!(!download(&transfers, &gone, "x.jpg", None, &url).await);

        settings.write().max_allowed_filesize = 2;
        assert!(!download(&transfers, dir.path(), "big.jpg", None, &url).await);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn aborted_download_cleans_up_partial_file() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!("http://{}/page", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npage").await.unwrap();
            std::future::pending::<()>().await;
        });
        let dir = tempfile::tempdir().unwrap();
        let chunk_notify = Arc::new(tokio::sync::Notify::new());
        let mut transfers = make_transfers(None, &Arc::default());
        transfers.on_chunk = Some(chunk_notify.clone());
        let downloading = {
            let dir = dir.path().to_owned();
            tokio::spawn(async move { download(&transfers, &dir, "page.jpg", None, &source).await })
        };
        chunk_notify.notified().await;
        downloading.abort();
        assert!(downloading.await.unwrap_err().is_cancelled());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn on_disk_and_concurrency_checks() {
        let _logs = enable_logs();
        let dir = tempfile::tempdir().unwrap();
        let f_ok = file("ok.jpg", Some(sha1_hex("good")));
        assert!(!on_disk(dir.path(), &f_ok).await);

        std::fs::create_dir(dir.path().join("dir.jpg")).unwrap();
        assert!(!on_disk(dir.path(), &file("dir.jpg", None)).await);
        // 删不掉的东西（这里是个目录）会留下一条警告，而不是让下载停下来。
        remove(&dir.path().join("dir.jpg"));

        let empty = dir.path().join("empty.jpg");
        std::fs::write(&empty, b"").unwrap();
        assert!(!on_disk(dir.path(), &file("empty.jpg", None)).await);
        assert!(!empty.exists());

        let bad = dir.path().join("bad.jpg");
        std::fs::write(&bad, b"wrong").unwrap();
        assert!(!on_disk(dir.path(), &file("bad.jpg", Some(sha1_hex("good")))).await);
        assert!(!bad.exists());

        std::fs::write(dir.path().join("ok.jpg"), b"good").unwrap();
        assert!(on_disk(dir.path(), &f_ok).await);
        assert!(on_disk(dir.path(), &file("ok.jpg", None)).await);

        let concurrency = |lines: &[(&str, &str)]| {
            let mut settings = Settings::default();
            for (k, v) in lines {
                settings.apply(k, v).unwrap();
            }
            make_transfers(None, &Arc::new(RwLock::new(settings))).concurrency()
        };
        assert_eq!(concurrency(&[]), CONCURRENT_DOWNLOADS);
        assert_eq!(concurrency(&[("throttle_bytes", "250000")]), 1);
        assert_eq!(
            concurrency(&[("throttle_bytes", "250000"), ("disable_download_bwm", "true")]),
            CONCURRENT_DOWNLOADS
        );
    }
}
