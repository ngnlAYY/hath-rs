//! Single gallery file transfer, SHA-1 verification, atomic rename, and on-disk check.

use std::fmt;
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

enum Failure {
    Fetch(FetchError),
    TooLarge(u64),
    Disk(io::Error),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "{error}"),
            Self::TooLarge(length) => {
                write!(f, "the reported length {length} exceeds the maximum allowed file size")
            }
            Self::Disk(error) => write!(f, "could not write the file: {error}"),
        }
    }
}

impl From<FetchError> for Failure {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Disk(error)
    }
}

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
        let digest = self.fetch(source, &partial.0, via_proxy).await;
        let complete = match (digest, &file.sha1) {
            (None, _) => false,
            (Some(actual), Some(expected)) if actual != *expected => {
                debug!("GalleryDownloader: Corrupted download for page={page}, forcing retry");
                false
            }
            (Some(_), _) => match tokio::fs::rename(&partial.0, &path).await {
                Ok(()) => true,
                Err(error) => {
                    warn!(
                        "GalleryDownloader: Could not move {} into place: {error}",
                        partial.0.display()
                    );
                    false
                }
            },
        };
        if complete {
            self.metrics.gallery_file_downloaded(started.elapsed());
            info!(
                "GalleryDownloader: Finished downloading gid={gid} page={page}: {}",
                file.filename
            );
        }
        complete
    }

    async fn fetch(&self, source: &str, path: &Path, via_proxy: bool) -> Option<String> {
        for attempt in 1..=FETCH_ATTEMPTS {
            match self.fetch_once(source, path, via_proxy && attempt < FETCH_ATTEMPTS).await {
                Ok(digest) => return Some(digest),
                Err(failure) => {
                    warn!(
                        "GalleryDownloader: Download failed (attempt {attempt} of {FETCH_ATTEMPTS}): {failure}"
                    );
                    if matches!(&failure, Failure::Fetch(error) if error.status() == Some(404)) {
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
        let limit = self.settings.read().max_allowed_filesize;
        let mut incoming = self.fetcher.get(source, &[], LIMITS, via_proxy).await?;
        if incoming.length() > limit {
            return Err(Failure::TooLarge(incoming.length()));
        }
        let mut output = tokio::fs::File::create(path).await?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        while let Some(chunk) = incoming.chunk().await? {
            output.write_all(&chunk).await?;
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
        output.flush().await?;
        output.sync_all().await?;
        Ok(hex::encode(digest.finish()))
    }
}

struct Partial(PathBuf);

impl Drop for Partial {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.0) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                warn!("GalleryDownloader: Could not delete {}: {error}", self.0.display());
            }
        }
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
            Some(expected) => sha1_of(path.clone()).await.is_ok_and(|actual| actual == *expected),
            None => true,
        };
    if !intact {
        remove(&path).await;
    }
    intact
}

async fn sha1_of(path: PathBuf) -> io::Result<String> {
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
        Ok(hex::encode(digest.finish()))
    });
    hashing.await.unwrap_or_else(|error| Err(io::Error::other(error)))
}

async fn remove(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => warn!("GalleryDownloader: Could not delete {}: {error}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::fetch::Local;
    use crate::rpc::mock::{http_reply, serve_http};
    use hath_protocol::sign::sha1_hex;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    fn file(name: &str, sha1: Option<String>) -> GalleryFile {
        GalleryFile {
            page: 7,
            fileindex: 1,
            xres: "org".to_owned(),
            sha1,
            filename: name.to_owned(),
        }
    }

    #[tokio::test]
    async fn downloads_handles_proxy_404_size_limit_and_sha1_mismatch() {
        let (source, _) = serve_http(|_, _| http_reply(200, "page")).await;
        let (proxy, proxy_reqs) = serve_http(|_, _| http_reply(502, "")).await;
        let dir = tempfile::tempdir().unwrap();
        let fetcher =
            Arc::new(Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap());
        let transfers = Transfers::new(Arc::default(), fetcher, Arc::default());
        let path = dir.path().join("page");
        assert_eq!(
            transfers.fetch(&format!("http://{source}/page"), &path, true).await,
            Some(sha1_hex("page"))
        );
        assert_eq!(proxy_reqs.lock().len(), 2);

        // 250-char name succeeds; SHA-1 mismatch rejects; 404 stops after 1 attempt; TooLarge rejects.
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        let settings = Arc::new(RwLock::new(settings));
        let transfers = Transfers::new(settings.clone(), fetcher, Arc::default());
        let long = file(&format!("{}.jpg", "a".repeat(250)), Some(sha1_hex("page")));
        assert!(
            transfers.download(1, dir.path(), &long, &format!("http://{source}/p"), false).await
        );
        assert_eq!(std::fs::read_to_string(dir.path().join(&long.filename)).unwrap(), "page");

        let bad_hash = file("bad.jpg", Some(sha1_hex("other")));
        assert!(
            !transfers
                .download(1, dir.path(), &bad_hash, &format!("http://{source}/p"), false)
                .await
        );
        assert!(!dir.path().join("bad.jpg").exists());

        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let (not_found, _) = serve_http(move |_, _| {
            h.fetch_add(1, Ordering::Relaxed);
            http_reply(404, "")
        })
        .await;
        assert!(
            !transfers
                .download(
                    1,
                    dir.path(),
                    &file("nf.jpg", None),
                    &format!("http://{not_found}/p"),
                    false
                )
                .await
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        settings.write().max_allowed_filesize = 2;
        assert!(
            !transfers
                .download(
                    1,
                    dir.path(),
                    &file("big.jpg", None),
                    &format!("http://{source}/p"),
                    false
                )
                .await
        );
        let err = Failure::Disk(io::Error::other("io"));
        assert!(err.to_string().contains("could not write"));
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
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let chunk_notify = Arc::new(tokio::sync::Notify::new());
        let mut transfers = Transfers::new(Arc::default(), fetcher, Arc::default());
        transfers.on_chunk = Some(chunk_notify.clone());
        let f = file("page.jpg", None);
        let downloading = {
            let dir = dir.path().to_owned();
            tokio::spawn(async move { transfers.download(1, &dir, &f, &source, false).await })
        };
        chunk_notify.notified().await;
        downloading.abort();
        assert!(downloading.await.unwrap_err().is_cancelled());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn on_disk_and_concurrency_checks() {
        let dir = tempfile::tempdir().unwrap();
        let f_ok = file("ok.jpg", Some(sha1_hex("good")));
        assert!(!on_disk(dir.path(), &f_ok).await);

        std::fs::create_dir(dir.path().join("dir.jpg")).unwrap();
        assert!(!on_disk(dir.path(), &file("dir.jpg", None)).await);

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
            let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
            Transfers::new(Arc::new(RwLock::new(settings)), fetcher, Arc::default()).concurrency()
        };
        assert_eq!(concurrency(&[]), CONCURRENT_DOWNLOADS);
        assert_eq!(concurrency(&[("throttle_bytes", "250000")]), 1);
        assert_eq!(
            concurrency(&[("throttle_bytes", "250000"), ("disable_download_bwm", "true")]),
            CONCURRENT_DOWNLOADS
        );
    }
}
