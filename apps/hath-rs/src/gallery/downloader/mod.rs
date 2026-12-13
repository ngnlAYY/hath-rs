//! Gallery downloader orchestrator: queue polling, directory prep, retries, and failure reporting.

mod transfer;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::fetch::Fetcher;
use crate::gallery::meta::{self, Gallery, GalleryFile};
use crate::metrics::Metrics;
use crate::rpc::RpcClient;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use parking_lot::RwLock;
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use self::transfer::Transfers;

const GALLERY_ROUNDS: u32 = 9;
const MAX_REPORTED_FAILURES: usize = 50;
const SPACE_MARGIN: u64 = 1_048_576_000;
const PAUSE_BETWEEN_FILES: Duration = Duration::from_secs(1);
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(5);
const PAUSE_WHEN_FULL: Duration = Duration::from_secs(300);
const INFO_FILENAME: &str = "galleryinfo.txt";

pub(crate) struct Downloader {
    pub(crate) credentials: Credentials,
    pub(crate) settings: Arc<RwLock<Settings>>,
    pub(crate) rpc: Arc<RpcClient>,
    pub(crate) fetcher: Arc<Fetcher>,
    pub(crate) download_dir: PathBuf,
    pub(crate) metrics: Arc<Metrics>,
}

impl Downloader {
    pub(crate) async fn run(&self) {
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

    async fn next_gallery(&self, finished: Option<(u32, &str)>) -> Option<Gallery> {
        let meta = self.rpc.fetch_queue(finished).await?;
        if meta == "INVALID_REQUEST" {
            warn!("GalleryDownloader: Request was rejected by the server");
        }
        if matches!(meta.as_str(), "INVALID_REQUEST" | "NO_PENDING_DOWNLOADS") {
            return None;
        }
        meta::parse(&meta, self.credentials.key())
            .inspect_err(|error| {
                warn!("GalleryDownloader: Failed to parse metadata for new gallery: {error}");
            })
            .ok()
    }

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
        let created = tokio::fs::create_dir_all(&dir).await;
        created
            .inspect_err(|error| {
                warn!("GalleryDownloader: Could not create {}: {error}", dir.display());
            })
            .ok()
            .map(|()| dir)
    }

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
                    progress.record(&gallery.files, result);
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
                    let complete = transfers.download(gid, &dir, &file, &source, attempt > 1).await;
                    (index, source, complete)
                });
            }
        }
        while let Some(result) = downloads.join_next().await {
            progress.record(&gallery.files, result);
        }
    }

    async fn source_for(&self, gid: u32, file: &GalleryFile, attempt: u32) -> Option<String> {
        let page = file.page;
        match self.rpc.downloader_fetch(gid, page, file.fileindex, &file.xres, attempt).await {
            Ok(Some(source)) if source.starts_with("http://") || source.starts_with("https://") => {
                return Some(source);
            }
            Ok(Some(_)) => warn!("Invalid protocol for source URL for page={page}"),
            Ok(None) => warn!("Failed to fetch source URL for page={page}"),
            Err(error) => warn!("Failed to fetch source URL for page={page}: {error}"),
        }
        None
    }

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

struct Progress {
    complete: Vec<bool>,
    attempts: Vec<u32>,
    failed_downloads: usize,
    failures: Vec<String>,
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

    fn hold_off(&mut self, pause: Duration) {
        self.not_before = self.not_before.max(Instant::now() + pause);
    }

    fn failed(&mut self) {
        self.failed_downloads += 1;
        self.hold_off(PAUSE_AFTER_FAILURE);
    }

    fn record(&mut self, files: &[GalleryFile], result: Result<(usize, String, bool), JoinError>) {
        match result {
            Ok((index, _, true)) => self.complete[index] = true,
            Ok((index, source, false)) => {
                let file = &files[index];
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

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    // IPv6 字面量 [::1] 自带冒号，只有冒号后面不含 ] 才是端口。
    host.rsplit_once(':').filter(|(_, port)| !port.contains(']')).map_or(host, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::tests::{downloader, enable_logs, file};

    #[tokio::test(start_paused = true)]
    async fn progress_and_host_of_behavior() {
        let _logs = enable_logs();
        let files = [file("page.jpg", None)];
        let mut progress = Progress::new(1);
        let start = Instant::now();
        progress.hold_off(PAUSE_BETWEEN_FILES);
        assert_eq!(progress.not_before - start, PAUSE_BETWEEN_FILES);

        progress.record(&files, Ok((0, "http://example.org:8080/first".to_owned(), false)));
        progress.record(&files, Ok((0, "http://example.org/second".to_owned(), false)));
        assert_eq!(progress.failures, ["example.org-1-org"]);
        assert_eq!(progress.failed_downloads, 2);
        assert_eq!(progress.not_before - start, PAUSE_AFTER_FAILURE);
        assert!(!progress.finished());

        let broken = tokio::spawn(async { panic!("boom") }).await.unwrap_err();
        progress.record(&files, Err(broken));
        assert_eq!(progress.failed_downloads, 3);

        progress.record(&files, Ok((0, "http://example.org/third".to_owned(), true)));
        assert!(progress.finished());
        progress.hold_off(PAUSE_BETWEEN_FILES);
        assert_eq!(progress.not_before - start, PAUSE_AFTER_FAILURE);

        assert_eq!(host_of("http://example.org/a/b?c"), "example.org");
        assert_eq!(host_of("https://example.org:8443/a"), "example.org");
        assert_eq!(host_of("http://user:secret@example.org:80"), "example.org");
        assert_eq!(host_of("http://[::1]/a"), "[::1]");
        assert_eq!(host_of("http://[::1]:80/a"), "[::1]");
    }

    #[test]
    fn free_space_check_honours_settings_and_survives_errors() {
        let _logs = enable_logs();
        let dir = tempfile::tempdir().unwrap();
        let mut dl = downloader(([127, 0, 0, 1], 9).into(), &dir.path().join("missing"));
        assert!(!dl.low_on_space());
        dl.settings.write().skip_free_space_check = false;
        // 检查不了就当空间够，只留一条警告。
        assert!(!dl.low_on_space());
        dl.download_dir = dir.path().to_owned();
        assert!(!dl.low_on_space());
        dl.settings.write().disk_remaining_bytes = u64::MAX;
        assert!(dl.low_on_space());
    }
}
