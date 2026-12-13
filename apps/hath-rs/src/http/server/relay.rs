//! 本地未命中时从上游边下边转发（ProxyFileDownloader），同文件并发请求共享一次回源。

use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::fetch::{FetchError, Incoming, Limits};
use crate::metrics::Metrics;
use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_protocol::hvfile::HvFile;
use hyper::StatusCode;
use parking_lot::Mutex;
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tracing::{debug, warn};

use super::{Shared, blocking};

pub(crate) const TEMP_FILE_PREFIX: &str = "proxyfile_";
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(300);
const LIMITS: Limits = Limits { stall: Duration::from_secs(30), total: DOWNLOAD_LIMIT };
const ATTEMPTS: usize = 3;
const BATCH_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) struct Relayed {
    pub(crate) handle: Arc<std::fs::File>,
    pub(crate) progress: watch::Receiver<u64>,
}

#[derive(Clone)]
pub(crate) enum Stage {
    Asking,
    Stored,
    Flowing(Relayed),
    Refused(StatusCode),
}

pub(crate) type Relays = Mutex<HashMap<HvFile, watch::Receiver<Stage>>>;

struct Listed<'a> {
    relays: &'a Relays,
    file: HvFile,
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.relays.lock().remove(&self.file);
    }
}

enum Failure {
    Fetch(FetchError),
    WrongLength(u64),
    TooLarge(u64),
    Disk(io::Error),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "{error}"),
            Self::WrongLength(length) => write!(
                f,
                "the reported length {length} does not match the expected length of the file"
            ),
            Self::TooLarge(length) => {
                write!(f, "the reported length {length} exceeds the maximum allowed file size")
            }
            Self::Disk(error) => write!(f, "could not write the temporary file: {error}"),
        }
    }
}

pub(crate) async fn start(
    shared: &Arc<Shared>,
    file: HvFile,
    fileindex: &str,
    xres: &str,
) -> Result<Option<Relayed>, StatusCode> {
    let launch = || {
        let (stage, watching) = watch::channel(Stage::Asking);
        let (shared, fileindex, xres) = (shared.clone(), fileindex.to_owned(), xres.to_owned());
        tokio::spawn(async move {
            let _listed = Listed { relays: &shared.relays, file };
            let cache = shared.cache.clone();
            if matches!(blocking(move || Ok(cache.holds(&file))).await, Ok(true)) {
                stage.send_replace(Stage::Stored);
                return;
            }
            let job = Job::new(&shared, file, &fileindex, &xres).await;
            match job.open().await {
                Ok((incoming, index, relayed, transfer)) => {
                    stage.send_replace(Stage::Flowing(relayed));
                    job.download(incoming, index, transfer).await;
                }
                Err(status) => {
                    stage.send_replace(Stage::Refused(status));
                }
            }
        });
        watching
    };
    let mut stage = shared.relays.lock().entry(file).or_insert_with(launch).clone();
    match stage.wait_for(|stage| !matches!(stage, Stage::Asking)).await.as_deref() {
        Ok(Stage::Stored) => Ok(None),
        Ok(Stage::Flowing(relayed)) => Ok(Some(relayed.clone())),
        Ok(Stage::Refused(status)) => Err(*status),
        Ok(Stage::Asking) | Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

struct Job {
    shared: Arc<Shared>,
    file: HvFile,
    sources: Vec<String>,
    signature: String,
    started: Instant,
}

impl Job {
    async fn new(shared: &Arc<Shared>, file: HvFile, fileindex: &str, xres: &str) -> Self {
        let fileid = file.to_string();
        let asked = Instant::now();
        let sources = match shared.rpc.static_range_fetch(fileindex, xres, &fileid).await {
            Ok(sources) => {
                shared.metrics.sources_fetched(asked.elapsed());
                sources
            }
            Err(error) => {
                warn!("Could not ask the server where to fetch {fileid} from: {error}");
                Vec::new()
            }
        };
        let signature = shared.credentials.hath_request(&fileid);
        Self { shared: shared.clone(), file, sources, signature, started: Instant::now() }
    }

    async fn open(&self) -> Result<(Incoming, usize, Relayed, Transfer), StatusCode> {
        let file = self.file;
        let mut status = StatusCode::INTERNAL_SERVER_ERROR;
        for index in 0..self.sources.len() {
            match self.request(index, true).await {
                Ok(incoming) => match self.begin().await {
                    Ok((relayed, transfer)) => return Ok((incoming, index, relayed, transfer)),
                    Err(error) => {
                        warn!("Could not create a temporary file for {file}: {error}");
                        return Err(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                },
                Err(failure) => {
                    warn!("Could not fetch {file} from upstream: {failure}");
                    if matches!(failure, Failure::WrongLength(_) | Failure::TooLarge(_)) {
                        status = StatusCode::BAD_GATEWAY;
                    }
                }
            }
        }
        Err(if self.sources.is_empty() { StatusCode::NOT_FOUND } else { status })
    }

    async fn request(&self, index: usize, via_proxy: bool) -> Result<Incoming, Failure> {
        let headers = [("Hath-Request", self.signature.as_str())];
        let incoming =
            self.shared.fetcher.get(&self.sources[index], &headers, LIMITS, via_proxy).await;
        let incoming = incoming.map_err(Failure::Fetch)?;
        let length = incoming.length();
        if length > self.shared.settings.read().max_allowed_filesize {
            return Err(Failure::TooLarge(length));
        }
        if length != u64::from(self.file.size()) {
            return Err(Failure::WrongLength(length));
        }
        Ok(incoming)
    }

    async fn begin(&self) -> io::Result<(Relayed, Transfer)> {
        let dir = self.shared.temp_dir.clone();
        let (writer, reader, temp) = blocking(move || {
            let mut builder = tempfile::Builder::new();
            builder.prefix(TEMP_FILE_PREFIX);
            builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
            let temp = builder.tempfile_in(dir)?;
            Ok((temp.reopen()?, temp.reopen()?, temp))
        })
        .await?;
        let (progress, watching) = watch::channel(0);
        let writer = tokio::fs::File::from_std(writer);
        let digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        let transfer = Transfer { temp, writer, digest, written: 0, progress };
        Ok((Relayed { handle: Arc::new(reader), progress: watching }, transfer))
    }

    async fn download(&self, first: Incoming, first_index: usize, mut transfer: Transfer) {
        let file = self.file;
        let fetching = self.fetch(first, first_index, &mut transfer);
        if tokio::time::timeout(DOWNLOAD_LIMIT, fetching).await.is_err() {
            warn!("The download time limit has expired while fetching {file} from upstream.");
        }
        let (written, digest, temp) = transfer.finish();
        let took = self.started.elapsed();
        if written != u64::from(file.size()) {
            debug!(
                "Proxy-downloaded file {file} is incomplete, and will not be stored. (bytes={written})"
            );
            return;
        }
        if digest.finish().as_ref() != file.hash() {
            debug!("Proxy-downloaded file {file} is corrupt, and will not be stored.");
            return;
        }
        self.shared.metrics.file_received(took);
        let cache = self.shared.cache.clone();
        match blocking(move || cache.import(temp.path(), &file)).await {
            Ok(()) => debug!("Proxy-downloaded file {file} was successfully stored in cache."),
            Err(error) => warn!("Could not store the proxy-downloaded file {file}: {error}"),
        }
    }

    async fn fetch(&self, first: Incoming, first_index: usize, transfer: &mut Transfer) {
        let mut first = Some(first);
        for attempt in 0..ATTEMPTS {
            let received = async {
                let incoming = match first.take() {
                    Some(incoming) => incoming,
                    None => {
                        let index = (first_index + attempt) % self.sources.len();
                        self.request(index, attempt + 1 < ATTEMPTS).await?
                    }
                };
                transfer.absorb(incoming, &self.shared.metrics).await
            };
            match received.await {
                Ok(()) => return,
                Err(failure @ Failure::Disk(_)) => {
                    warn!("Fetching {} from upstream was given up: {failure}", self.file);
                    return;
                }
                Err(failure) => debug!(
                    "Fetching {} from upstream failed (attempt {} of {ATTEMPTS}): {failure}",
                    self.file,
                    attempt + 1
                ),
            }
        }
    }
}

struct Transfer {
    temp: NamedTempFile,
    writer: tokio::fs::File,
    digest: Context,
    written: u64,
    progress: watch::Sender<u64>,
}

impl Transfer {
    async fn absorb(&mut self, mut incoming: Incoming, metrics: &Metrics) -> Result<(), Failure> {
        let mut skip = self.written;
        let mut batch = Vec::new();
        loop {
            let next = if batch.is_empty() {
                Some(incoming.chunk().await)
            } else {
                tokio::task::yield_now().await;
                ready_now(incoming.chunk()).await
            };
            let mut chunk = match next {
                None => {
                    self.write(&mut batch, metrics).await?;
                    continue;
                }
                Some(Ok(Some(chunk))) => chunk,
                Some(Ok(None)) => break,
                Some(Err(error)) => {
                    self.write(&mut batch, metrics).await?;
                    return Err(Failure::Fetch(error));
                }
            };
            let skipped = usize::try_from(skip).map_or(chunk.len(), |skip| skip.min(chunk.len()));
            batch.extend_from_slice(&chunk.split_off(skipped));
            skip -= u64::try_from(skipped).unwrap_or(skip);
            if batch.len() >= BATCH_BYTES {
                self.write(&mut batch, metrics).await?;
            }
        }
        self.write(&mut batch, metrics).await
    }

    /// 丢下写入端和进度发送端，让等进度的读者知道不会再有新数据。
    fn finish(self) -> (u64, Context, NamedTempFile) {
        (self.written, self.digest, self.temp)
    }

    async fn write(&mut self, batch: &mut Vec<u8>, metrics: &Metrics) -> Result<(), Failure> {
        if batch.is_empty() {
            return Ok(());
        }
        self.writer.write_all(batch).await.map_err(Failure::Disk)?;
        self.writer.flush().await.map_err(Failure::Disk)?;
        self.digest.update(batch);
        let length = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        metrics.upstream_bytes(length);
        self.written += length;
        self.progress.send_replace(self.written);
        batch.clear();
        Ok(())
    }
}

async fn ready_now<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    poll_fn(|context| match fut.as_mut().poll(context) {
        Poll::Ready(output) => Poll::Ready(Some(output)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::{Setup, bind_with, rpc_elsewhere, store};

    #[tokio::test]
    async fn waiters_get_an_answer_however_the_fetch_ends() {
        assert_eq!(ready_now(std::future::ready(7)).await, Some(7));
        assert_eq!(ready_now(tokio::task::yield_now()).await, None);

        let dir = tempfile::tempdir().unwrap();
        let stored = store(dir.path(), "0123456789");
        let nowhere = rpc_elsewhere().await;
        let fixture = bind_with(dir.path(), &[stored], nowhere, Setup::default()).await;
        let shared = &fixture.server.shared;
        // 要回源时文件已经进了缓存：不必回源
        assert!(matches!(start(shared, stored, "1", "org").await, Ok(None)));

        // 回源的任务没给回音就结束了：清单里的这一项随之撤掉，等着的人得到 500，不会一直等下去
        let file = HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-0-jpg").unwrap();
        let (stage, watching) = watch::channel(Stage::Asking);
        shared.relays.lock().insert(file, watching);
        let waiting = tokio::spawn({
            let shared = shared.clone();
            async move { start(&shared, file, "1", "org").await }
        });
        while stage.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }
        drop((stage, Listed { relays: &shared.relays, file }));
        assert_eq!(waiting.await.unwrap().err(), Some(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(shared.relays.lock().is_empty());

        let refused = shared.fetcher.get(&format!("http://{nowhere}/"), &[], LIMITS, false).await;
        let disk = io::Error::other("disk full");
        let failures = [Failure::WrongLength(5), Failure::TooLarge(9), Failure::Disk(disk)];
        for failure in failures.into_iter().chain(refused.err().map(Failure::Fetch)) {
            assert!(!failure.to_string().is_empty());
        }
    }
}
