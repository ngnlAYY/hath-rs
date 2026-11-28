//! 向服务器要排着队的画廊，把里面的文件逐个下载到下载目录。

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hath_fetch::{FetchError, Fetcher, Limits};
use hath_metrics::Metrics;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use sha1::{Digest, Sha1};
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use crate::meta::{self, Gallery, GalleryFile};

/// 一个文件一次下载的时限：总共五分钟，其间对方最多可以沉默 10 秒，与官方客户端一致。
const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(300) };

/// 同一个来源最多试这么多次。
const FETCH_ATTEMPTS: u32 = 3;

/// 一个画廊最多从头到尾过这么多遍。
const GALLERY_ROUNDS: u32 = 9;

/// 失败过的来源超过这么多就不报了，与官方客户端一致。
const MAX_REPORTED_FAILURES: usize = 50;

/// 除了设置里要求保留的空间，下载目录所在的磁盘还要多留这么多。
const SPACE_MARGIN: u64 = 1_048_576_000;

const PAUSE_AFTER_SUCCESS: Duration = Duration::from_secs(1);
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(5);
const PAUSE_WHEN_FULL: Duration = Duration::from_secs(300);

/// 画廊下载完之后，说明文字存成这个文件。
const INFO_FILENAME: &str = "galleryinfo.txt";

/// 还没下载完的文件带着这个后缀，免得半截的文件被当成完整的。
const PARTIAL_SUFFIX: &str = ".part";

/// 一次下载没有成功的原因。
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

pub struct Downloader {
    pub credentials: Credentials,
    pub settings: Arc<RwLock<Settings>>,
    pub rpc: Arc<RpcClient>,
    pub fetcher: Arc<Fetcher>,
    /// 每个画廊在这下面有一个自己的目录。
    pub download_dir: PathBuf,
    /// 下载了多少都记在这里面。
    pub metrics: Arc<Metrics>,
}

impl Downloader {
    /// 把排着队的画廊都下载完，然后返回。
    pub async fn run(&self) {
        // 刚处理完的那个画廊：向服务器要下一个时顺便告诉它
        let mut finished: Option<(u32, String)> = None;
        let mut failures = Vec::new();
        loop {
            self.report_failures(&failures).await;
            let done = finished.as_ref().map(|(gid, minxres)| (*gid, minxres.as_str()));
            let Some(gallery) = self.next_gallery(done).await else {
                break;
            };
            let Some(dir) = self.prepare_directory(&gallery).await else {
                break;
            };
            self.metrics.gallery_started();
            info!("GalleryDownloader: Starting download of gallery: {}", gallery.title);
            failures = self.download_gallery(&gallery, &dir).await;
            finished = Some((gallery.gid, gallery.minxres));
        }
        info!("GalleryDownloader: Download thread finished.");
    }

    async fn report_failures(&self, failures: &[String]) {
        if failures.is_empty() || failures.len() > MAX_REPORTED_FAILURES {
            return;
        }
        let reported = self.rpc.report_download_failures(failures).await;
        debug!(
            "Reported {} download failures with response {}",
            failures.len(),
            if reported.is_ok() { "OK" } else { "FAIL" }
        );
    }

    /// 向服务器要下一个画廊；队列空了、或者拿到的东西不能用时是 None。
    async fn next_gallery(&self, finished: Option<(u32, &str)>) -> Option<Gallery> {
        let meta = self.rpc.fetch_queue(finished).await?;
        match meta.as_str() {
            "INVALID_REQUEST" => {
                warn!("GalleryDownloader: Request was rejected by the server");
                return None;
            }
            "NO_PENDING_DOWNLOADS" => return None,
            _ => {}
        }
        match meta::parse(&meta, self.credentials.key()) {
            Ok(gallery) => Some(gallery),
            Err(error) => {
                warn!("GalleryDownloader: Failed to parse metadata for new gallery: {error}");
                None
            }
        }
    }

    /// 建好画廊的目录。目录名里有文件系统不接受的字符时，退回只有 gid 的名字。
    async fn prepare_directory(&self, gallery: &Gallery) -> Option<PathBuf> {
        let name = gallery.directory_name(self.settings.read().max_filename_length);
        if name.contains(std::path::is_separator) {
            warn!("GalleryDownloader: Unexpected download location.");
            return None;
        }
        let dir = self.download_dir.join(&name);
        if tokio::fs::create_dir_all(&dir).await.is_ok() {
            return Some(dir);
        }
        warn!(
            "GalleryDownloader: Could not create gallery download directory \"{name}\". Your filesystem may not support Unicode. Attempting fallback."
        );
        let dir = self.download_dir.join(gallery.fallback_directory_name());
        match tokio::fs::create_dir_all(&dir).await {
            Ok(()) => Some(dir),
            Err(error) => {
                warn!("GalleryDownloader: Could not create {}: {error}", dir.display());
                None
            }
        }
    }

    /// 下载一个画廊，返回失败过的来源。
    async fn download_gallery(&self, gallery: &Gallery, dir: &Path) -> Vec<String> {
        let mut job = Job { downloader: self, gallery, dir, failures: Vec::new() };
        let count = gallery.files.len();
        let mut complete = vec![false; count];
        let mut attempts = vec![0u32; count];
        let mut failed_downloads = 0;
        for _ in 0..GALLERY_ROUNDS {
            if complete.iter().all(|&done| done) || failed_downloads >= count * 2 {
                break;
            }
            for (index, file) in gallery.files.iter().enumerate() {
                if complete[index] {
                    continue;
                }
                let pause = if self.low_on_space() {
                    warn!(
                        "GalleryDownloader: Download suspended; there is less than the minimum allowed space left on the storage device."
                    );
                    PAUSE_WHEN_FULL
                } else if job.on_disk(file).await {
                    complete[index] = true;
                    Duration::ZERO
                } else {
                    attempts[index] += 1;
                    if job.download(file, attempts[index]).await {
                        complete[index] = true;
                        PAUSE_AFTER_SUCCESS
                    } else {
                        failed_downloads += 1;
                        PAUSE_AFTER_FAILURE
                    }
                };
                tokio::time::sleep(pause).await;
            }
        }

        if complete.iter().all(|&done| done) {
            info!("GalleryDownloader: Finished download of gallery: {}", gallery.title);
            let info_file = dir.join(INFO_FILENAME);
            if let Err(error) = tokio::fs::write(info_file, &gallery.information).await {
                warn!("GalleryDownloader: Could not write galleryinfo file: {error}");
            }
        } else {
            warn!("GalleryDownloader: Permanently failed downloading gallery: {}", gallery.title);
        }
        job.failures
    }

    /// 下载目录所在的磁盘是不是快满了。
    fn low_on_space(&self) -> bool {
        let reserve = {
            let settings = self.settings.read();
            if settings.skip_free_space_check {
                return false;
            }
            settings.disk_remaining_bytes.saturating_add(SPACE_MARGIN)
        };
        match fs4::free_space(&self.download_dir) {
            Ok(free) => free < reserve,
            Err(error) => {
                warn!("GalleryDownloader: Could not check the free disk space: {error}");
                false
            }
        }
    }

    /// 把 source 下载到 path，返回内容的 SHA-1；同一个地址失败了就再试，总共最多三次。
    async fn fetch(&self, source: &str, path: &Path, via_proxy: bool) -> Option<String> {
        for attempt in 1..=FETCH_ATTEMPTS {
            // 与 hath-rust 一样，最后一次不走代理：也许毛病就出在它身上
            match self.fetch_once(source, path, via_proxy && attempt < FETCH_ATTEMPTS).await {
                Ok(digest) => return Some(digest),
                Err(failure) => {
                    warn!(
                        "GalleryDownloader: Download failed (attempt {attempt} of {FETCH_ATTEMPTS}): {failure}"
                    );
                    // 与官方客户端一样，对方说没有这个文件就不再试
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
        let (limit, rate) = {
            let settings = self.settings.read();
            let rate = if settings.disable_download_bwm { 0 } else { settings.throttle_bytes };
            (settings.max_allowed_filesize, rate)
        };
        let mut incoming = self.fetcher.get(source, &[], LIMITS, via_proxy).await?;
        if incoming.length() > limit {
            return Err(Failure::TooLarge(incoming.length()));
        }
        let mut output = tokio::fs::File::create(path).await?;
        let mut digest = Sha1::new();
        while let Some(chunk) = incoming.chunk().await? {
            output.write_all(&chunk).await?;
            digest.update(&chunk);
            self.metrics.gallery_bytes(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if rate > 0 {
                // 限速：每收下一块，就歇到这一块按限速该用的时间过完
                let seconds = chunk.len() as f64 / rate as f64;
                tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
            }
        }
        output.flush().await?;
        Ok(hex::encode(digest.finalize()))
    }
}

/// 正在下载的一个画廊。
struct Job<'a> {
    downloader: &'a Downloader,
    gallery: &'a Gallery,
    dir: &'a Path,
    /// 失败过的来源，不重复。
    failures: Vec<String>,
}

impl Job<'_> {
    /// 这个文件是不是已经完好地在盘上了。在盘上但内容不对的话，删掉它。
    async fn on_disk(&self, file: &GalleryFile) -> bool {
        let path = self.dir.join(&file.filename);
        let Ok(metadata) = tokio::fs::metadata(&path).await else {
            return false;
        };
        if !metadata.is_file() {
            return false;
        }
        let intact = metadata.len() > 0
            && match &file.sha1 {
                Some(expected) => {
                    sha1_of(path.clone()).await.is_ok_and(|actual| actual == *expected)
                }
                None => true,
            };
        if !intact {
            remove(&path).await;
        }
        intact
    }

    /// 向服务器要一个来源并下载这个文件。attempt 是第几次为它要来源。
    async fn download(&mut self, file: &GalleryFile, attempt: u32) -> bool {
        let (gid, page) = (self.gallery.gid, file.page);
        let rpc = &self.downloader.rpc;
        let source =
            match rpc.downloader_fetch(gid, page, file.fileindex, &file.xres, attempt).await {
                Ok(Some(source)) => source,
                Ok(None) => {
                    warn!("Failed to fetch source URL for page={page}");
                    return false;
                }
                Err(error) => {
                    warn!("Failed to fetch source URL for page={page}: {error}");
                    return false;
                }
            };
        if !source.starts_with("http://") && !source.starts_with("https://") {
            warn!("Invalid protocol for source URL for page={page}");
            return false;
        }

        let path = self.dir.join(&file.filename);
        let partial = self.dir.join(format!("{}{PARTIAL_SUFFIX}", file.filename));
        let started = Instant::now();
        // 与官方客户端一样，头一次直连，再试时才走图片代理
        let digest = self.downloader.fetch(&source, &partial, attempt > 1).await;
        let complete = match (digest, &file.sha1) {
            (None, _) => false,
            (Some(actual), Some(expected)) if actual != *expected => {
                debug!("GalleryDownloader: Corrupted download for page={page}, forcing retry");
                false
            }
            (Some(_), _) => match tokio::fs::rename(&partial, &path).await {
                Ok(()) => true,
                Err(error) => {
                    warn!(
                        "GalleryDownloader: Could not move {} into place: {error}",
                        partial.display()
                    );
                    false
                }
            },
        };
        if complete {
            self.downloader.metrics.gallery_file_downloaded(started.elapsed());
            info!(
                "GalleryDownloader: Finished downloading gid={gid} page={page}: {}",
                file.filename
            );
        } else {
            let failure = format!("{}-{}-{}", host_of(&source), file.fileindex, file.xres);
            if !self.failures.contains(&failure) {
                self.failures.push(failure);
            }
            remove(&partial).await;
        }
        complete
    }
}

/// 文件内容的 SHA-1（十六进制）。
async fn sha1_of(path: PathBuf) -> io::Result<String> {
    let hashing = tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(path)?;
        let mut digest = Sha1::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
        }
        Ok(hex::encode(digest.finalize()))
    });
    hashing.await.unwrap_or_else(|error| Err(io::Error::other(error)))
}

/// 删掉一个文件；它本来就不在不算错。
async fn remove(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => warn!("GalleryDownloader: Could not delete {}: {error}", path.display()),
    }
}

/// 地址里的主机名，上报失败的来源时用。
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    // 去掉端口。方括号里的 IPv6 地址自己也带冒号
    match host.rfind(':') {
        Some(colon) if !host[colon..].contains(']') => &host[..colon],
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hath_fetch::Local;
    use hath_protocol::sign::sha1_hex;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    /// 一台假服务器：不管问什么都答复 response。返回它的地址，和它被问了几回。
    async fn answering(response: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counting = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                counting.fetch_add(1, Ordering::SeqCst);
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (address, asked)
    }

    #[tokio::test]
    async fn the_last_try_at_a_file_passes_the_proxy_by() {
        let (source, _) = answering("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage").await;
        let (proxy, forwarded) =
            answering("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
        let dir = tempfile::tempdir().unwrap();
        let settings = Arc::new(RwLock::new(Settings::default()));
        let credentials = Credentials::new(12345, "abcdefghij0123456789").unwrap();
        let proxy = format!("http://{proxy}");
        let fetcher = Arc::new(Fetcher::new(Some(&proxy), Local::default()).unwrap());
        // 下载一个文件用不着问服务器，所以这个 RpcClient 谁也不会去连
        let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
        let downloader = Downloader {
            credentials,
            settings,
            rpc,
            fetcher,
            download_dir: dir.path().to_owned(),
            metrics: Arc::default(),
        };
        let path = dir.path().join("page");

        let digest = downloader.fetch(&format!("http://{source}/page"), &path, true).await;

        assert_eq!(digest, Some(sha1_hex("page")));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "page");
        assert_eq!(forwarded.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_host_is_what_failures_are_reported_by() {
        assert_eq!(host_of("http://example.org/a/b?c"), "example.org");
        assert_eq!(host_of("https://example.org:8443/a"), "example.org");
        assert_eq!(host_of("http://user:secret@example.org:80"), "example.org");
        assert_eq!(host_of("http://[::1]:8080/a"), "[::1]");
        assert_eq!(host_of("http://[::1]/a"), "[::1]");
    }
}
