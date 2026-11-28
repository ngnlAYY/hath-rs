//! 向服务器要排着队的画廊，把里面的文件下载到下载目录。

mod transfer;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hath_fetch::Fetcher;
use hath_metrics::Metrics;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use self::transfer::Transfers;
use crate::meta::{self, Gallery, GalleryFile};

/// 一个画廊最多从头到尾过这么多遍。
const GALLERY_ROUNDS: u32 = 9;

/// 失败过的来源超过这么多就不报了，与官方客户端一致。
const MAX_REPORTED_FAILURES: usize = 50;

/// 除了设置里要求保留的空间，下载目录所在的磁盘还要多留这么多。
const SPACE_MARGIN: u64 = 1_048_576_000;

/// 向服务器要到一个来源之后，隔这么久才要下一个。
const PAUSE_BETWEEN_FILES: Duration = Duration::from_secs(1);
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(5);
const PAUSE_WHEN_FULL: Duration = Duration::from_secs(300);

/// 画廊下载完之后，说明文字存成这个文件。
const INFO_FILENAME: &str = "galleryinfo.txt";

/// 画廊下载器，和它要用到的、由应用装配好的东西。
pub struct Downloader {
    /// 客户端的 ID 和密钥：核对画廊的文件清单是不是服务器发给本客户端的要用。
    pub credentials: Credentials,
    /// 运行期设置：限速多少、文件最大多大，都照它来。
    pub settings: Arc<RwLock<Settings>>,
    /// 向服务器要队列里的画廊、打听文件的来源、报告下载失败，都经过它。
    pub rpc: Arc<RpcClient>,
    /// 下载文件用的 HTTP 客户端。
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
        let transfers =
            Transfers::new(self.settings.clone(), self.fetcher.clone(), self.metrics.clone());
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
            failures = self.download_gallery(&gallery, &dir, &transfers).await;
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
    async fn download_gallery(
        &self,
        gallery: &Gallery,
        dir: &Path,
        transfers: &Transfers,
    ) -> Vec<String> {
        let count = gallery.files.len();
        let mut progress = Progress::new(count);
        for _ in 0..GALLERY_ROUNDS {
            if progress.finished() || progress.failed_downloads >= count * 2 {
                break;
            }
            self.go_through(gallery, dir, transfers, &mut progress).await;
        }

        if progress.finished() {
            info!("GalleryDownloader: Finished download of gallery: {}", gallery.title);
            let info_file = dir.join(INFO_FILENAME);
            if let Err(error) = tokio::fs::write(info_file, &gallery.information).await {
                warn!("GalleryDownloader: Could not write galleryinfo file: {error}");
            }
        } else {
            warn!("GalleryDownloader: Permanently failed downloading gallery: {}", gallery.title);
        }
        progress.failures
    }

    /// 把还没下完的文件过一遍。向服务器要来源是一个一个来的，下载可以几个同时进行。
    async fn go_through(
        &self,
        gallery: &Gallery,
        dir: &Path,
        transfers: &Transfers,
        progress: &mut Progress,
    ) {
        let mut downloads = JoinSet::new();
        for (index, file) in gallery.files.iter().enumerate() {
            if progress.complete[index] {
                continue;
            }
            while downloads.len() >= transfers.concurrency() {
                if let Some(result) = downloads.join_next().await {
                    progress.record(gallery, result);
                }
            }
            tokio::time::sleep_until(progress.not_before).await;
            if self.low_on_space() {
                warn!(
                    "GalleryDownloader: Download suspended; there is less than the minimum allowed space left on the storage device."
                );
                progress.hold_off(PAUSE_WHEN_FULL);
            } else if transfer::on_disk(dir, file).await {
                progress.complete[index] = true;
            } else {
                progress.attempts[index] += 1;
                let attempt = progress.attempts[index];
                let Some(source) = self.source_for(gallery.gid, file, attempt).await else {
                    progress.failed();
                    continue;
                };
                progress.hold_off(PAUSE_BETWEEN_FILES);
                let (transfers, dir, file) = (transfers.clone(), dir.to_owned(), file.clone());
                let gid = gallery.gid;
                downloads.spawn(async move {
                    // 与官方客户端一样，头一次直连，再试时才走图片代理
                    let complete = transfers.download(gid, &dir, &file, &source, attempt > 1).await;
                    (index, source, complete)
                });
            }
        }
        while let Some(result) = downloads.join_next().await {
            progress.record(gallery, result);
        }
    }

    /// 向服务器要 file 的一个来源。attempt 是第几次为它要。
    async fn source_for(&self, gid: u32, file: &GalleryFile, attempt: u32) -> Option<String> {
        let page = file.page;
        let source = self.rpc.downloader_fetch(gid, page, file.fileindex, &file.xres, attempt);
        let source = match source.await {
            Ok(Some(source)) => source,
            Ok(None) => {
                warn!("Failed to fetch source URL for page={page}");
                return None;
            }
            Err(error) => {
                warn!("Failed to fetch source URL for page={page}: {error}");
                return None;
            }
        };
        if !source.starts_with("http://") && !source.starts_with("https://") {
            warn!("Invalid protocol for source URL for page={page}");
            return None;
        }
        Some(source)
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
}

/// 一个画廊下载到哪一步了。
struct Progress {
    /// 每个文件是不是已经完好地在盘上了。
    complete: Vec<bool>,
    /// 每个文件向服务器要过几次来源。
    attempts: Vec<u32>,
    /// 没下成的次数。
    failed_downloads: usize,
    /// 失败过的来源，不重复。
    failures: Vec<String>,
    /// 到这个时刻才再向服务器要来源。
    not_before: Instant,
}

impl Progress {
    fn new(count: usize) -> Self {
        Self {
            complete: vec![false; count],
            attempts: vec![0; count],
            failed_downloads: 0,
            failures: Vec::new(),
            not_before: Instant::now(),
        }
    }

    fn finished(&self) -> bool {
        self.complete.iter().all(|&done| done)
    }

    /// 从现在起至少歇上 pause 这么久，才再向服务器要来源。
    fn hold_off(&mut self, pause: Duration) {
        self.not_before = self.not_before.max(Instant::now() + pause);
    }

    /// 有一个文件这一回没下成。
    fn failed(&mut self) {
        self.failed_downloads += 1;
        self.hold_off(PAUSE_AFTER_FAILURE);
    }

    /// 记下一个文件下载的结果：它在画廊里排第几、是从哪个来源取的、成了没有。
    fn record(&mut self, gallery: &Gallery, result: Result<(usize, String, bool), JoinError>) {
        match result {
            Ok((index, _, true)) => self.complete[index] = true,
            Ok((index, source, false)) => {
                let file = &gallery.files[index];
                let failure = format!("{}-{}-{}", host_of(&source), file.fileindex, file.xres);
                if !self.failures.contains(&failure) {
                    self.failures.push(failure);
                }
                self.failed();
            }
            Err(error) => {
                warn!("GalleryDownloader: A download broke off: {error}");
                self.failed();
            }
        }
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
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_failed_download_is_reported_once_and_puts_the_next_request_off() {
        let page = GalleryFile {
            page: 1,
            fileindex: 500,
            xres: "org".to_owned(),
            sha1: None,
            filename: "page.jpg".to_owned(),
        };
        let gallery = Gallery {
            gid: 78,
            minxres: "org".to_owned(),
            title: "One page".to_owned(),
            files: vec![page],
            information: String::new(),
        };
        let mut progress = Progress::new(1);
        let start = Instant::now();
        progress.hold_off(PAUSE_BETWEEN_FILES);
        assert_eq!(progress.not_before - start, PAUSE_BETWEEN_FILES);

        progress.record(&gallery, Ok((0, "http://example.org:8080/first".to_owned(), false)));
        progress.record(&gallery, Ok((0, "http://example.org/second".to_owned(), false)));
        assert_eq!(progress.failures, ["example.org-500-org"]);
        assert_eq!(progress.failed_downloads, 2);
        assert_eq!(progress.not_before - start, PAUSE_AFTER_FAILURE);
        assert!(!progress.finished());

        progress.record(&gallery, Ok((0, "http://example.org/third".to_owned(), true)));
        assert!(progress.finished());
        // 已经定下要歇的那么久，不因为后来的事缩短
        progress.hold_off(PAUSE_BETWEEN_FILES);
        assert_eq!(progress.not_before - start, PAUSE_AFTER_FAILURE);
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
