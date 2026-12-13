//! Single gallery file transfer, SHA-1 verification, atomic rename, and on-disk check.

use std::error::Error;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::Downloader;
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

type Failure = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
pub(super) struct Transfers {
    settings: Arc<RwLock<Settings>>,
    fetcher: Arc<Fetcher>,
    metrics: Arc<Metrics>,
    throttle: Option<Arc<Throttle>>,
}

impl Transfers {
    pub(super) fn new(downloader: &Downloader) -> Self {
        let settings = downloader.settings.read();
        let rate = if settings.disable_download_bwm { 0 } else { settings.throttle_bytes };
        Self {
            settings: downloader.settings.clone(),
            fetcher: downloader.fetcher.clone(),
            metrics: downloader.metrics.clone(),
            throttle: Throttle::new(rate).map(Arc::new),
        }
    }

    pub(super) fn concurrency(&self) -> usize {
        if self.throttle.is_some() { 1 } else { CONCURRENT_DOWNLOADS }
    }

    /// 下载到 dir 里的 {page}.part，核对 SHA-1 后改名成 file 的名字；不成就删掉临时文件。
    pub(super) async fn download(
        &self,
        gid: u32,
        dir: &Path,
        file: &GalleryFile,
        source: &str,
        via_proxy: bool,
    ) -> bool {
        let page = file.page;
        let partial = dir.join(format!("{page}.part"));
        let (guard, shown) = (Partial(&partial), partial.display());
        let started = Instant::now();
        let placed = match self.fetch(source, &partial, via_proxy).await {
            Some(actual) if file.sha1.as_ref().is_some_and(|expected| *expected != actual) => {
                debug!("GalleryDownloader: Corrupted download for page={page}, forcing retry");
                false
            }
            Some(_) => tokio::fs::rename(&partial, dir.join(&file.filename))
                .await
                .inspect_err(|e| warn!("GalleryDownloader: Could not move {shown} into place: {e}"))
                .is_ok(),
            None => false,
        };
        // 走到这里就由下面收拾，guard 只管半路被取消的情形；它只借着路径，忘掉它不漏东西。
        std::mem::forget(guard);
        if !placed {
            remove(partial).await;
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
                Err(error) => {
                    warn!(
                        "GalleryDownloader: Download failed (attempt {attempt} of {FETCH_ATTEMPTS}): {error}"
                    );
                    if error.downcast_ref::<FetchError>().is_some_and(|e| e.status() == Some(404)) {
                        break;
                    }
                }
            }
        }
        None
    }

    async fn fetch_once(&self, source: &str, path: &Path, proxy: bool) -> Result<String, Failure> {
        let disk = |error: io::Error| format!("could not write the file: {error}");
        let limit = self.settings.read().max_allowed_filesize;
        let mut incoming = self.fetcher.get(source, &[], LIMITS, proxy).await?;
        let length = incoming.length();
        if length > limit {
            Err(format!("the reported length {length} exceeds the maximum allowed file size"))?;
        }
        let mut output = tokio::fs::File::create(path).await.map_err(disk)?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        while let Some(chunk) = incoming.chunk().await? {
            output.write_all(&chunk).await.map_err(disk)?;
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

/// 下载任务半路被取消时删掉写了一半的临时文件。drop 里等不了，交给另起的任务去删。
struct Partial<'a>(&'a Path);

impl Drop for Partial<'_> {
    fn drop(&mut self) {
        tokio::spawn(remove(self.0.to_owned()));
    }
}

/// file 是否已经完好地在 dir 里。空的、SHA-1 不对的删掉，好重新下载。
pub(super) async fn on_disk(dir: &Path, file: &GalleryFile) -> bool {
    let path = dir.join(&file.filename);
    let length = match tokio::fs::metadata(&path).await {
        Ok(metadata) if metadata.is_file() => metadata.len(),
        _ => return false,
    };
    let intact = length > 0 && (file.sha1.is_none() || sha1_of(path.clone()).await == file.sha1);
    if !intact {
        remove(path).await;
    }
    intact
}

async fn sha1_of(path: PathBuf) -> Option<String> {
    let hashing = tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(path)?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        let mut buffer = vec![0; 64 * 1024];
        while let read @ 1.. = file.read(&mut buffer)? {
            digest.update(&buffer[..read]);
        }
        io::Result::Ok(hex::encode(digest.finish()))
    });
    hashing.await.ok().and_then(Result::ok)
}

/// 文件本来就不在不算出错。
async fn remove(path: PathBuf) {
    if let Err(error) = tokio::fs::remove_file(&path).await
        && error.kind() != io::ErrorKind::NotFound
    {
        warn!("GalleryDownloader: Could not delete {}: {error}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::tests::{downloader, enable_logs, file, slow_source};
    use crate::rpc::mock::{closed_addr, http_reply, serve_http};
    use hath_protocol::sign::sha1_hex;
    use std::fs;

    #[tokio::test(start_paused = true)]
    async fn failed_downloads_leave_no_partial_files() {
        let _logs = enable_logs();
        let (source, requests) = serve_http(|req, _| match req.split(' ').nth(1).unwrap() {
            "/missing" => http_reply(404, ""),
            "/short" => b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npage".to_vec(),
            _ => http_reply(200, "page"),
        })
        .await;
        let (slow, _) = slow_source(Duration::from_secs(1)).await;
        let dir = tempfile::tempdir().unwrap();
        let dl = downloader(closed_addr(), dir.path());
        dl.settings.write().apply("throttle_bytes", "1000000").unwrap();
        let transfers = Transfers::new(&dl);
        let download = async |dir: &Path, name: &str, sha1: Option<String>, url: &str| {
            transfers.download(1, dir, &file(name, sha1), url, false).await
        };
        let page = format!("http://{source}/page");
        // 文件名取到 250 个字符的上限也能落盘。
        let long = format!("{}.jpg", "a".repeat(250));
        assert!(download(dir.path(), &long, Some(sha1_hex("page")), &page).await);
        assert_eq!(fs::read_to_string(dir.path().join(&long)).unwrap(), "page");
        // 内容对不上、目标被非空目录占着、404（只试一次）、正文不全、目录不在：都不成。
        fs::create_dir_all(dir.path().join("taken.jpg/inner")).unwrap();
        assert!(!download(dir.path(), "bad.jpg", Some(sha1_hex("other")), &page).await);
        assert!(!download(dir.path(), "taken.jpg", None, &page).await);
        assert!(!download(dir.path(), "nf.jpg", None, &format!("http://{source}/missing")).await);
        assert!(!download(dir.path(), "short.jpg", None, &format!("http://{source}/short")).await);
        assert!(!download(&dir.path().join("gone"), "x.jpg", None, &page).await);
        // 写不进盘（/dev/full；一块的错在 flush 时才报，两块的在第二次写时报）、落不了盘（/dev/null
        // 不能 fsync）：都不成，删掉的只是临时文件那个符号链接。
        let slow = format!("http://{slow}/");
        for (device, url) in [("/dev/full", &page), ("/dev/full", &slow), ("/dev/null", &page)] {
            std::os::unix::fs::symlink(device, dir.path().join("7.part")).unwrap();
            assert!(!download(dir.path(), "disk.jpg", None, url).await, "{device} {url}");
        }
        dl.settings.write().max_allowed_filesize = 2;
        assert!(!download(dir.path(), "big.jpg", None, &page).await);
        assert_eq!(requests.lock().iter().filter(|r| r.starts_with("GET /missing ")).count(), 1);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_download_leaves_no_partial_file() {
        let (source, _) = slow_source(Duration::from_secs(5)).await;
        let dir = tempfile::tempdir().unwrap();
        let transfers = Transfers::new(&downloader(closed_addr(), dir.path()));
        let (page, url) = (file("page.jpg", None), format!("http://{source}/"));
        {
            let mut download =
                std::pin::pin!(transfers.download(1, dir.path(), &page, &url, false));
            // 暂停的时钟只在别的事都做完时才往前走：超时的时候半截正文已经写进了临时文件。
            assert!(tokio::time::timeout(Duration::from_secs(1), &mut download).await.is_err());
            assert_eq!(fs::read(dir.path().join("7.part")).unwrap(), b"pa");
        } // 下载在这里被丢掉，同任务被取消一样。
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn on_disk_keeps_only_intact_files() {
        let _logs = enable_logs();
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir(at("dir.jpg")).unwrap();
        fs::write(at("empty.jpg"), b"").unwrap();
        fs::write(at("bad.jpg"), b"wrong").unwrap();
        fs::write(at("ok.jpg"), b"good").unwrap();
        let good = Some(sha1_hex("good"));
        for (name, sha1, intact) in [
            ("missing.jpg", None, false),
            ("dir.jpg", None, false),
            ("empty.jpg", None, false),
            ("bad.jpg", good.clone(), false),
            ("ok.jpg", good, true),
            ("ok.jpg", None, true),
        ] {
            assert_eq!(on_disk(dir.path(), &file(name, sha1)).await, intact, "{name}");
        }
        // 空的、内容不对的删掉；目录不是文件，不碰它。
        assert!(!at("empty.jpg").exists() && !at("bad.jpg").exists() && at("dir.jpg").exists());
        // 删不掉的东西（这里是个目录）只留一条警告。
        remove(at("dir.jpg")).await;
    }
}
