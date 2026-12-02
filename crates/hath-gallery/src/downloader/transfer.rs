//! 把画廊里的一个文件下载下来：取回内容，核对无误后放进画廊的目录。

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_fetch::{FetchError, Fetcher, Limits};
use hath_metrics::Metrics;
use hath_protocol::settings::Settings;
use hath_throttle::Throttle;
use parking_lot::RwLock;
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use crate::meta::GalleryFile;

/// 一个文件一次下载的时限：总共五分钟，其间对方最多可以沉默 10 秒，与官方客户端一致。
const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(300) };

/// 同一个来源最多试这么多次。
const FETCH_ATTEMPTS: u32 = 3;

/// 不限速时同时下载这么多个文件，与 hath-rust 一样。
const CONCURRENT_DOWNLOADS: usize = 4;

/// 还没下载完的文件先叫页码加这个后缀，免得半截的文件被当成完整的。不在它最后的名字后面
/// 接后缀：那个名字可以长到文件系统容许的上限，再接上几个字符就建不出来了。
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

/// 下载文件要用到的东西。几个文件同时下载时各拿一份。
#[derive(Clone)]
pub(super) struct Transfers {
    settings: Arc<RwLock<Settings>>,
    fetcher: Arc<Fetcher>,
    metrics: Arc<Metrics>,
    /// 下载的限速；不限速时是 None。
    throttle: Option<Arc<Throttle>>,
}

impl Transfers {
    /// 与官方客户端一样，限速照这一趟下载开始时的设置。
    pub(super) fn new(
        settings: Arc<RwLock<Settings>>,
        fetcher: Arc<Fetcher>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let rate = {
            let settings = settings.read();
            if settings.disable_download_bwm { 0 } else { settings.throttle_bytes }
        };
        Self { settings, fetcher, metrics, throttle: Throttle::new(rate).map(Arc::new) }
    }

    /// 可以同时下载几个文件。限着速就像官方客户端那样一个一个来：几个文件分同一份带宽，
    /// 哪个也快不了，反倒都容易拖过时限。
    pub(super) fn concurrency(&self) -> usize {
        if self.throttle.is_some() { 1 } else { CONCURRENT_DOWNLOADS }
    }

    /// 把 file 从 source 下载下来，核对无误后放进画廊的目录 dir。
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
        let limit = self.settings.read().max_allowed_filesize;
        let mut incoming = self.fetcher.get(source, &[], LIMITS, via_proxy).await?;
        if incoming.length() > limit {
            return Err(Failure::TooLarge(incoming.length()));
        }
        let mut output = tokio::fs::File::create(path).await?;
        let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        while let Some(chunk) = incoming.chunk().await? {
            output.write_all(&chunk).await?;
            digest.update(&chunk);
            self.metrics.gallery_bytes(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if let Some(throttle) = &self.throttle {
                throttle.acquire(chunk.len()).await;
            }
        }
        output.flush().await?;
        // 内容先落盘，调用的那一边才把它改成正式的名字：不然断电之后，画廊里会留下一个名字对、
        // 内容却没写全的文件
        output.sync_all().await?;
        Ok(hex::encode(digest.finish()))
    }
}

/// 画廊目录里还没下载完的那个文件，丢下它时删掉：没下成，或者要退出了、下载被半路丢下，都
/// 不在画廊里留下半截的文件。下成了的话它已经改成正式的名字，这里删时它本来就不在了。
/// 半路被丢下时已经不能再等什么，所以就地删，不交给阻塞线程池。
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

/// file 是不是已经完好地在画廊的目录 dir 里了。在盘上但内容不对的话，删掉它。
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

/// 文件内容的 SHA-1（十六进制）。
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

/// 删掉一个文件；它本来就不在不算错。
async fn remove(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => warn!("GalleryDownloader: Could not delete {}: {error}", path.display()),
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
        let proxy = format!("http://{proxy}");
        let fetcher = Arc::new(Fetcher::new(Some(&proxy), Local::default()).unwrap());
        let transfers = Transfers::new(Arc::default(), fetcher, Arc::default());
        let path = dir.path().join("page");

        let digest = transfers.fetch(&format!("http://{source}/page"), &path, true).await;

        assert_eq!(digest, Some(sha1_hex("page")));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "page");
        assert_eq!(forwarded.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_file_with_the_longest_name_the_server_may_give_is_downloaded() {
        let (source, _) = answering("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage").await;
        let dir = tempfile::tempdir().unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let transfers = Transfers::new(Arc::default(), fetcher, Arc::default());
        // 250 个字符加扩展名：再长一点文件系统就不收了
        let file = GalleryFile {
            page: 7,
            fileindex: 1,
            xres: "org".to_owned(),
            sha1: Some(sha1_hex("page")),
            filename: format!("{}.jpg", "a".repeat(250)),
        };

        let source = format!("http://{source}/page");
        assert!(transfers.download(1, dir.path(), &file, &source, false).await);

        assert_eq!(std::fs::read_to_string(dir.path().join(&file.filename)).unwrap(), "page");
        // 下载时用的那个名字没有留下
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_download_broken_off_leaves_nothing_behind() {
        // 给了一半的内容就不作声了，也不断开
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
        let transfers = Transfers::new(Arc::default(), fetcher, Arc::default());
        let file = GalleryFile {
            page: 7,
            fileindex: 1,
            xres: "org".to_owned(),
            sha1: None,
            filename: "page.jpg".to_owned(),
        };
        let downloading = {
            let dir = dir.path().to_owned();
            tokio::spawn(async move { transfers.download(1, &dir, &file, &source, false).await })
        };
        let partial = dir.path().join("7.part");
        let halfway = async {
            while std::fs::metadata(&partial).map_or(true, |metadata| metadata.len() < 4) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), halfway).await.unwrap();

        // 要退出时，正在下载的任务就是这样被丢下的
        downloading.abort();
        assert!(downloading.await.unwrap_err().is_cancelled());

        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn files_are_downloaded_one_at_a_time_under_a_speed_limit() {
        let concurrency = |lines: &[(&str, &str)]| {
            let mut settings = Settings::default();
            for (key, value) in lines {
                settings.apply(key, value).unwrap();
            }
            let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
            Transfers::new(Arc::new(RwLock::new(settings)), fetcher, Arc::default()).concurrency()
        };
        assert_eq!(concurrency(&[]), CONCURRENT_DOWNLOADS);
        assert_eq!(concurrency(&[("throttle_bytes", "250000")]), 1);
        let unlimited = [("throttle_bytes", "250000"), ("disable_download_bwm", "true")];
        assert_eq!(concurrency(&unlimited), CONCURRENT_DOWNLOADS);
    }
}
