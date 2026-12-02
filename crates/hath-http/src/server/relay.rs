//! 本地没有的文件：向上游取，边下载边转给请求方，下完并核对无误后收进缓存。
//! 对应官方客户端的 ProxyFileDownloader。同一个文件同时有几个请求来要时，只取一回。

use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_fetch::{FetchError, Incoming, Limits};
use hath_metrics::Metrics;
use hath_protocol::hvfile::HvFile;
use hyper::StatusCode;
use parking_lot::Mutex;
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tracing::{debug, warn};

use super::{Shared, blocking};

/// 临时文件名的前缀，与官方客户端一致。
pub const TEMP_FILE_PREFIX: &str = "proxyfile_";

/// 整个下载的时限，与官方客户端一致。
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(300);

/// 向上游要一次的时限：上游最多可以沉默 30 秒，与官方客户端一致。
const LIMITS: Limits = Limits { stall: Duration::from_secs(30), total: DOWNLOAD_LIMIT };

/// 中途断了的话，总共最多向上游要这么多次。
const ATTEMPTS: usize = 3;

/// 正文攒到这么多就写进临时文件，不再看后面的到了没有。
const BATCH_BYTES: usize = 64 * 1024;

/// 一个正在从上游下载的文件，供答复请求的那一边读。
#[derive(Clone)]
pub(crate) struct Relayed {
    /// 下载任务正在写的那个临时文件。要这个文件的各个请求共用这一个句柄，各自按位置读，
    /// 不动它的读写位置。
    pub(crate) handle: Arc<std::fs::File>,
    /// 已经写进临时文件的字节数。下载任务结束时通道关闭：那时还没收全，就是下载失败了。
    pub(crate) progress: watch::Receiver<u64>,
}

/// 向上游取一个文件，走到了哪一步。
#[derive(Clone)]
pub(crate) enum Stage {
    /// 还在问服务器去哪里取、等上游答复。
    Asking,
    /// 不用取：文件已经在缓存里了。
    Stored,
    /// 上游答复了，正文正在下载。
    Flowing(Relayed),
    /// 取不了；带着的是该答复给请求方的状态码。
    Refused(StatusCode),
}

/// 眼下正在向上游取的文件，和各自走到了哪一步。
pub(crate) type Relays = Mutex<HashMap<HvFile, watch::Receiver<Stage>>>;

/// 登记表里 file 的那一项，由取它的任务拿着。任务不管怎么收场，哪怕是中途出了岔子（panic），
/// 这一项都跟着没：不然以后谁来要这个文件，搭上的都是一回早已没了的下载。
struct Listed<'a> {
    relays: &'a Relays,
    file: HvFile,
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.relays.lock().remove(&self.file);
    }
}

/// 向上游取文件时出的岔子。
enum Failure {
    Fetch(FetchError),
    /// 上游声明的长度与文件的长度不符。
    WrongLength(u64),
    /// 上游声明的长度超过了设置里允许的文件大小。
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

/// 向上游取 file，或者搭上已经在取它的那一回。上游的响应头回来、确认可用之后返回，正文由
/// 另一个任务接着下载；取不了时返回该答复给请求方的状态码。
///
/// 得到 None 是不用取：请求方在缓存里没找到它、再到这里来的工夫，上一回下载把它收进缓存了。
pub(crate) async fn start(
    shared: &Arc<Shared>,
    file: HvFile,
    fileindex: &str,
    xres: &str,
) -> Result<Option<Relayed>, StatusCode> {
    let mut stage = shared
        .relays
        .lock()
        .entry(file)
        .or_insert_with(|| launch(shared, file, fileindex, xres))
        .clone();
    match stage.wait_for(|stage| !matches!(stage, Stage::Asking)).await.as_deref() {
        Ok(Stage::Stored) => Ok(None),
        Ok(Stage::Flowing(relayed)) => Ok(Some(relayed.clone())),
        Ok(Stage::Refused(status)) => Err(*status),
        // 取文件的任务没留下结果就没了：它中途出了岔子
        Ok(Stage::Asking) | Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// 起一个任务去取 file，返回的通道上看得到它走到了哪一步。请求方中途走了，它也照样做完。
fn launch(
    shared: &Arc<Shared>,
    file: HvFile,
    fileindex: &str,
    xres: &str,
) -> watch::Receiver<Stage> {
    let (stage, watching) = watch::channel(Stage::Asking);
    let (shared, fileindex, xres) = (shared.clone(), fileindex.to_owned(), xres.to_owned());
    tokio::spawn(async move {
        // 任务收场时文件要么已经在缓存里，要么没取成：再有人来要，就不该搭这一回了
        let _listed = Listed { relays: &shared.relays, file };
        // 上一回下载是先把文件收进缓存、再从登记表里除名的，而这个任务登记在它除名之后：它
        // 收进去的文件这时一定看得到。登记着的这段时间里也没有别人会去取这个文件
        let cache = shared.cache.clone();
        if matches!(blocking(move || Ok(cache.holds(&file))).await, Ok(true)) {
            stage.send_replace(Stage::Stored);
            return;
        }
        let job = Job::new(&shared, file, &fileindex, &xres).await;
        match job.open().await {
            Ok((incoming, index, relayed, temp, transfer)) => {
                stage.send_replace(Stage::Flowing(relayed));
                job.download(incoming, index, temp, transfer).await;
            }
            Err(status) => {
                stage.send_replace(Stage::Refused(status));
            }
        }
    });
    watching
}

/// 取一个文件要用到的东西。
struct Job {
    shared: Arc<Shared>,
    file: HvFile,
    /// 服务器给的来源地址。
    sources: Vec<String>,
    /// Hath-Request 头的内容，上游凭它确认请求来自本客户端。
    signature: String,
    /// 知道了去哪里取、开始向上游要的时候。
    started: Instant,
}

impl Job {
    /// 问服务器 file 可以去哪里取。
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
        Self {
            shared: shared.clone(),
            file,
            sources,
            signature: shared.credentials.hath_request(&fileid),
            started: Instant::now(),
        }
    }

    /// 挨个来源去要，直到有一个答复得可用，再备好临时文件。得到那个响应、它是第几个来源，
    /// 以及下载要用的东西；都不行时得到该答复给请求方的状态码。
    async fn open(
        &self,
    ) -> Result<(Incoming, usize, Relayed, NamedTempFile, Transfer), StatusCode> {
        let file = self.file;
        // 与官方客户端一样：没有来源是 404，来源都连不上是 500，有来源答复了但长度不能接受是 502
        let mut status = if self.sources.is_empty() {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        for index in 0..self.sources.len() {
            match self.request(index, true).await {
                Ok(incoming) => {
                    let (relayed, temp, transfer) = self.begin().await.map_err(|error| {
                        warn!("Could not create a temporary file for {file}: {error}");
                        StatusCode::INTERNAL_SERVER_ERROR
                    })?;
                    return Ok((incoming, index, relayed, temp, transfer));
                }
                Err(failure) => {
                    warn!("Could not fetch {file} from upstream: {failure}");
                    if matches!(failure, Failure::WrongLength(_) | Failure::TooLarge(_)) {
                        status = StatusCode::BAD_GATEWAY;
                    }
                }
            }
        }
        Err(status)
    }

    /// 向第 index 个来源要这个文件；对方声明的长度不对就不要。via_proxy 是有图片代理时走不走它。
    async fn request(&self, index: usize, via_proxy: bool) -> Result<Incoming, Failure> {
        let headers = [("Hath-Request", self.signature.as_str())];
        let incoming =
            self.shared.fetcher.get(&self.sources[index], &headers, LIMITS, via_proxy).await?;
        let length = incoming.length();
        if length > self.shared.settings.read().max_allowed_filesize {
            return Err(Failure::TooLarge(length));
        }
        if length != u64::from(self.file.size()) {
            return Err(Failure::WrongLength(length));
        }
        Ok(incoming)
    }

    /// 建好临时文件：一头给下载写，一头给答复请求的那一边读。
    async fn begin(&self) -> io::Result<(Relayed, NamedTempFile, Transfer)> {
        let dir = self.shared.temp_dir.clone();
        let (temp, writer, reader) = blocking(move || {
            let mut builder = tempfile::Builder::new();
            builder.prefix(TEMP_FILE_PREFIX);
            // 临时文件平常只有属主读得了，而这一个下完就是缓存里的文件：给它普通文件的权限
            #[cfg(unix)]
            builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
            let temp = builder.tempfile_in(dir)?;
            let (writer, reader) = (temp.reopen()?, temp.reopen()?);
            Ok((temp, writer, reader))
        })
        .await?;
        let (progress, watching) = watch::channel(0);
        let transfer = Transfer {
            writer: tokio::fs::File::from_std(writer),
            digest: Context::new(&SHA1_FOR_LEGACY_USE_ONLY),
            written: 0,
            progress,
        };
        let handle = Arc::new(reader);
        Ok((Relayed { handle, progress: watching }, temp, transfer))
    }

    /// 把文件收全、核对、收进缓存。
    async fn download(
        &self,
        first: Incoming,
        first_index: usize,
        temp: NamedTempFile,
        mut transfer: Transfer,
    ) {
        let file = self.file;
        let fetching = self.fetch(first, first_index, &mut transfer);
        if tokio::time::timeout(DOWNLOAD_LIMIT, fetching).await.is_err() {
            warn!("The download time limit has expired while fetching {file} from upstream.");
        }
        let (written, digest) = transfer.finish();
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

    /// 把正文收下来；中途断了就换下一个来源，接着已经收下的部分继续。写不进临时文件（比如磁盘
    /// 满了）就不再要：换个来源也一样写不进去，与 hath-rust 一样就此作罢。
    async fn fetch(&self, first: Incoming, first_index: usize, transfer: &mut Transfer) {
        let mut first = Some(first);
        for attempt in 0..ATTEMPTS {
            let received = async {
                let incoming = match first.take() {
                    Some(incoming) => incoming,
                    None => {
                        let index = (first_index + attempt) % self.sources.len();
                        // 与 hath-rust 一样，最后一次不走代理：也许毛病就出在它身上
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

/// 下载的进展：写到哪里了，写下的内容的摘要是多少。
struct Transfer {
    writer: tokio::fs::File,
    digest: Context,
    written: u64,
    progress: watch::Sender<u64>,
}

impl Transfer {
    /// 收下一个响应的正文。重试时对方又从头发起，已经收下的部分跳过。
    ///
    /// 已经到了的几块攒成一批再写：写一回要等阻塞线程一个来回，读的那一边也要醒一回。只攒已经
    /// 到了的，下一块还在路上就先把攒下的写下去，读的那一边不会因此晚看到。
    async fn absorb(&mut self, mut incoming: Incoming, metrics: &Metrics) -> Result<(), Failure> {
        let mut skip = self.written;
        let mut batch = Vec::new();
        loop {
            let next = if batch.is_empty() {
                Some(incoming.chunk().await)
            } else {
                // 先让一回：连接那一头每次只往正文里放一块，等这边取走了才去读下一块；不让它一回，
                // 后面的哪怕早就到了也还放不进来
                tokio::task::yield_now().await;
                ready_now(incoming.chunk()).await
            };
            let mut chunk = match next {
                // 下一块还在路上
                None => {
                    self.write(&mut batch, metrics).await?;
                    continue;
                }
                Some(Ok(Some(chunk))) => chunk,
                Some(Ok(None)) => break,
                // 断在半路：已经收下的照样写下，换个来源时从它后面接着收
                Some(Err(error)) => {
                    self.write(&mut batch, metrics).await?;
                    return Err(error.into());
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

    /// 把攒下的 batch 写进临时文件、算进摘要，再让读的那一边看到；batch 随之清空。
    async fn write(&mut self, batch: &mut Vec<u8>, metrics: &Metrics) -> Result<(), Failure> {
        if batch.is_empty() {
            return Ok(());
        }
        self.writer.write_all(batch).await?;
        // 数据真正落进文件之后，才能让读的那一边看到
        self.writer.flush().await?;
        self.digest.update(batch);
        let length = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        metrics.upstream_bytes(length);
        self.written += length;
        self.progress.send_replace(self.written);
        batch.clear();
        Ok(())
    }

    /// 结束下载，得到写下的字节数和内容的摘要。进度通道随之关闭，读的那一边不会再空等。
    fn finish(self) -> (u64, Context) {
        (self.written, self.digest)
    }
}

/// fut 这就有结果的话得到它；还没有的话得到 None，不等，也不再要它。只能用在半路丢下也不丢
/// 东西的 future 上，比如 Incoming::chunk：数据只在它完成的那一刻才交出来。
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

    #[tokio::test]
    async fn only_what_is_already_there_is_taken_without_waiting() {
        assert_eq!(ready_now(std::future::ready(7)).await, Some(7));
        assert_eq!(ready_now(std::future::pending::<u8>()).await, None);
        // 让一回才有结果的，这一回也算还没有
        assert_eq!(ready_now(tokio::task::yield_now()).await, None);
    }

    fn some_file() -> HvFile {
        HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-0-jpg").unwrap()
    }

    #[tokio::test]
    async fn a_fetch_that_panics_does_not_stay_listed() {
        let file = some_file();
        let relays = Arc::new(Relays::default());
        let (_stage, watching) = watch::channel(Stage::Asking);
        relays.lock().insert(file, watching);

        let fetching = tokio::spawn({
            let relays = relays.clone();
            async move {
                let _listed = Listed { relays: &relays, file };
                panic!("the fetch broke off");
            }
        });

        assert!(fetching.await.unwrap_err().is_panic());
        assert!(relays.lock().is_empty());
    }
}
