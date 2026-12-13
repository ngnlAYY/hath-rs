//! 流式正文来源：缓存文件、上游转存文件与测速随机数据。

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::cache::Cache;
use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_protocol::hvfile::HvFile;
use hyper::body::Bytes;
use tracing::{debug, warn};

use super::blocking;
use super::body::Sink;
use super::relay::Relayed;
use crate::http::throttle::MAX_CHUNK;

const RELAY_STALL: Duration = Duration::from_secs(30);
const PREFETCH: u64 = 2 * 1024 * 1024;
/// 到阻塞线程上读一趟，最多读出几块来。
const BATCH: usize = 4;

fn next_length(remaining: u64, chunk_size: usize) -> usize {
    usize::try_from(remaining).map_or(chunk_size, |remaining| remaining.min(chunk_size))
}

fn noise_block() -> &'static Bytes {
    static NOISE: OnceLock<Bytes> = OnceLock::new();
    NOISE.get_or_init(|| {
        let mut noise = vec![0; MAX_CHUNK];
        fastrand::fill(&mut noise);
        Bytes::from(noise)
    })
}

pub(crate) async fn send_file(
    sink: Sink,
    handle: File,
    file: HvFile,
    span: Range<u64>,
    verify: bool,
    cache: Arc<Cache>,
) {
    let handle = Arc::new(handle);
    let mut digest = verify.then(|| Context::new(&SHA1_FOR_LEGACY_USE_ONLY));
    let (mut remaining, mut prefetched, mut read) = (span.end - span.start, 0, Bytes::new());
    while remaining > 0 {
        let length = next_length(remaining, sink.chunk_size());
        sink.turn(length).await;
        let at = span.end - remaining;
        let chunk = next_chunk(&mut read, &handle, at, length, remaining, &mut prefetched).await;
        let Ok(chunk) = chunk.inspect_err(|error| {
            warn!("Could not read {file} from the cache: {error}");
        }) else {
            return;
        };
        if let Some(digest) = &mut digest {
            digest.update(&chunk);
        }
        remaining -= u64::try_from(chunk.len()).unwrap_or(remaining);
        // 连接拿到最后一块就不再来要了，校验得赶在交出最后一块之前做完
        if remaining == 0
            && digest.take().is_some_and(|digest| digest.finish().as_ref() != file.hash())
        {
            discard(cache.clone(), file).await;
        }
        sink.send(chunk).await;
    }
}

/// 发的时候算出来的散列和文件名对不上：从缓存里删掉。
pub(super) async fn discard(cache: Arc<Cache>, file: HvFile) {
    warn!("{file} turned out to be corrupt while it was being sent; deleting it from the cache.");
    if let Err(error) = blocking(move || cache.delete(&file)).await {
        warn!("Could not delete the corrupt file {file}: {error}");
    }
}

/// 取下一块：上一趟多读出来的还没发完就先用它，用完了再读一趟。
async fn next_chunk(
    read: &mut Bytes,
    handle: &Arc<File>,
    offset: u64,
    length: usize,
    available: u64,
    prefetched: &mut u64,
) -> io::Result<Bytes> {
    if read.is_empty() {
        *read = read_some(handle, offset, length, available, prefetched).await?.into();
    }
    Ok(read.split_to(length.min(read.len())))
}

/// 从 offset 起读出 length 字节。页缓存里现成的直接取；不然到阻塞线程上读，这一趟不便宜，
/// 所以在 available 之内一次读出 BATCH 块来，并请内核把此后 PREFETCH 这么长先读进来。
/// prefetched 记着已经请到了哪里，一段只请一次。
async fn read_some(
    handle: &Arc<File>,
    offset: u64,
    length: usize,
    available: u64,
    prefetched: &mut u64,
) -> io::Result<Vec<u8>> {
    if let Some(chunk) = read_once(handle, offset, length, false) {
        return Ok(chunk);
    }
    let length = next_length(available, length.saturating_mul(BATCH));
    let ahead = offset >= *prefetched;
    if ahead {
        *prefetched = offset.saturating_add(PREFETCH);
    }
    let handle = handle.clone();
    blocking(move || {
        if ahead {
            prefetch(&handle, offset);
        }
        read_once(&handle, offset, length, true)
            .map_or_else(|| read_at(&handle, offset, length), Ok)
    })
    .await
}

/// 请内核把 offset 起 PREFETCH 这么长先读进页缓存。
fn prefetch(handle: &File, offset: u64) {
    let (Ok(offset), Ok(length)) = (offset.try_into(), PREFETCH.try_into()) else { return };
    // SAFETY: 仅对已打开的文件描述符发出预读建议，不触及内存。
    let failed = unsafe {
        libc::posix_fadvise(handle.as_raw_fd(), offset, length, libc::POSIX_FADV_WILLNEED)
    };
    if failed != 0 {
        debug!("Could not ask for read-ahead: {}", io::Error::from_raw_os_error(failed));
    }
}

/// 一次系统调用把 offset 起的 length 字节读进一块没清零的新内存，没读满就返回 None。
/// wait 为假时只取页缓存里现成的，绝不等磁盘。
pub(super) fn read_once(handle: &File, offset: u64, length: usize, wait: bool) -> Option<Vec<u8>> {
    let mut chunk = Vec::<u8>::with_capacity(length);
    let target = libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: length };
    let offset = libc::off_t::try_from(offset).ok()?;
    let flags = if wait { 0 } else { libc::RWF_NOWAIT };
    // SAFETY: target 指向 chunk 的已分配未初始化容量，调用期间独占；内核只写不读。
    let read = unsafe { libc::preadv2(handle.as_raw_fd(), &raw const target, 1, offset, flags) };
    if usize::try_from(read).ok()? != length {
        return None;
    }
    // SAFETY: 上面已确认内核恰好写入了 length 个字节。
    unsafe { chunk.set_len(length) };
    Some(chunk)
}

fn read_at(handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut chunk = vec![0; length];
    handle.read_exact_at(&mut chunk, offset)?;
    Ok(chunk)
}

pub(crate) async fn send_relay(sink: Sink, relayed: Relayed, length: u64) {
    let Relayed { handle, mut progress } = relayed;
    // 刚写出来的数据就在页缓存里，用不着请内核预读
    let (mut sent, mut prefetched, mut read) = (0, u64::MAX, Bytes::new());
    while sent < length {
        let news = progress.wait_for(|&written| written > sent);
        let available = match tokio::time::timeout(RELAY_STALL, news).await {
            Ok(Ok(written)) => *written,
            _ => return,
        };
        while sent < available {
            let size = next_length(available - sent, sink.chunk_size());
            sink.turn(size).await;
            let chunk =
                next_chunk(&mut read, &handle, sent, size, available - sent, &mut prefetched);
            let Ok(chunk) = chunk.await.inspect_err(|error| {
                warn!("Could not read back a file that is being fetched from upstream: {error}");
            }) else {
                return;
            };
            sent += u64::try_from(chunk.len()).unwrap_or(length);
            sink.send(chunk).await;
        }
    }
}

pub(crate) async fn send_random(sink: Sink, length: u64) {
    let noise = noise_block();
    let mut remaining = length;
    while remaining > 0 {
        let chunk = noise.slice(..next_length(remaining, sink.chunk_size()));
        sink.turn(chunk.len()).await;
        remaining -= u64::try_from(chunk.len()).unwrap_or(remaining);
        sink.send(chunk).await;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use hath_protocol::settings::Settings;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;
    use crate::http::server::body::Body;
    use crate::http::server::body::tests::served;
    use crate::http::tests::store;

    /// 缓存里登记着内容是 claimed 的文件，磁盘上实际是 actual。
    fn cache_with(claimed: &str, actual: &str) -> (TempDir, Arc<Cache>, HvFile) {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), claimed);
        fs::write(file.local_path(dir.path()), actual).unwrap();
        let mut settings = Settings::default();
        settings.apply("static_ranges", &format!("{:04x}", file.static_range())).unwrap();
        let cache = Arc::new(Cache::open(dir.path(), &settings).unwrap());
        (dir, cache, file)
    }

    fn sending(cache: &Arc<Cache>, file: HvFile, verify: bool) -> Body {
        let (handle, _) = cache.open_file(&file).unwrap().unwrap();
        let (span, cache) = (0..u64::from(file.size()), cache.clone());
        Body::stream(Vec::new(), &Arc::default(), |sink| {
            send_file(sink, handle, file, span, verify, cache)
        })
    }

    /// 像连接那样把正文取到头，或者收够 limit 字节就不再要了。
    async fn collect(body: Body, limit: usize) -> Vec<u8> {
        let (mut body, mut received) = (served(body), Vec::new());
        while received.len() < limit
            && let Some(chunk) = body.next().await
        {
            received.extend_from_slice(&chunk);
        }
        received
    }

    #[tokio::test]
    async fn corrupt_files_are_deleted_once_fully_sent_and_broken_reads_end_the_body() {
        // 连接拿到最后一块就不再来要：损坏的文件这时已经删掉了；没校验的、没发完的不删
        let (good, bad) =
            ("a".repeat((BATCH + 2) * MAX_CHUNK), "b".repeat((BATCH + 2) * MAX_CHUNK));
        for (claimed, actual, verify, limit) in [
            ("0123456789", "0123456780", true, 10),
            ("0123456789", "0123456789", true, usize::MAX),
            ("0123456789", "0123456780", false, usize::MAX),
            (good.as_str(), bad.as_str(), true, (BATCH + 1) * MAX_CHUNK),
        ] {
            let (dir, cache, file) = cache_with(claimed, actual);
            let received = collect(sending(&cache, file, verify), limit).await;
            assert_eq!(received, actual.as_bytes()[..limit.min(actual.len())]);
            let deleted = verify && claimed != actual && limit >= actual.len();
            assert_eq!(file.local_path(dir.path()).exists(), !deleted, "{actual:.10} {verify}");
        }

        // 缓存文件被截断时，读出错并中止发送
        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        let body = sending(&cache, file, false);
        fs::write(file.local_path(dir.path()), "0123").unwrap();
        assert_eq!(collect(body, usize::MAX).await, b"");

        // 上游没写出什么就失败、写出一段后失败、说写出了却读不出来：写出的照发，然后结束。
        // 放在真磁盘上，刚写的数据才能从页缓存里直接取
        let disk =
            tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let path = disk.path().join("relay");
        fs::write(&path, "0123").unwrap();
        let handle = Arc::new(File::open(&path).unwrap());
        assert_eq!(read_at(&handle, 1, 2).unwrap(), b"12");
        for (written, expected) in [(0, ""), (4, "0123"), (10, "")] {
            let relayed = Relayed { handle: handle.clone(), progress: watch::channel(written).1 };
            let body =
                Body::stream(Vec::new(), &Arc::default(), |sink| send_relay(sink, relayed, 10));
            assert_eq!(collect(body, usize::MAX).await, expected.as_bytes(), "{written}");
        }
    }
}
