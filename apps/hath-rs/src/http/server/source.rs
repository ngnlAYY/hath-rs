//! 流式正文来源：缓存文件、上游转存文件与测速随机数据。

use std::fs::File;
use std::io;
use std::ops::Range;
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
        if read.is_empty() {
            let reading =
                read_some(&handle, span.end - remaining, length, remaining, &mut prefetched);
            read = match reading.await {
                Ok(read) => read.into(),
                Err(error) => {
                    warn!("Could not read {file} from the cache: {error}");
                    return;
                }
            };
        }
        let chunk = read.split_to(length.min(read.len()));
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
            prefetch(&handle, offset, PREFETCH);
        }
        read_once(&handle, offset, length, true)
            .map_or_else(|| read_at(&handle, offset, length), Ok)
    })
    .await
}

#[cfg(target_os = "linux")]
fn prefetch(handle: &File, offset: u64, length: u64) {
    use std::os::fd::AsRawFd;

    let (Ok(offset), Ok(length)) = (libc::off_t::try_from(offset), libc::off_t::try_from(length))
    else {
        return;
    };
    // SAFETY: 仅对已打开的文件描述符发出预读建议，不触及内存。
    let failed = unsafe {
        libc::posix_fadvise(handle.as_raw_fd(), offset, length, libc::POSIX_FADV_WILLNEED)
    };
    if failed != 0 {
        debug!("Could not ask for read-ahead: {}", io::Error::from_raw_os_error(failed));
    }
}

#[cfg(not(target_os = "linux"))]
fn prefetch(_handle: &File, _offset: u64, _length: u64) {}

/// 一次系统调用把 offset 起的 length 字节读进一块没清零的新内存，没读满就返回 None。
/// wait 为假时只取页缓存里现成的，绝不等磁盘。
#[cfg(target_os = "linux")]
pub(super) fn read_once(handle: &File, offset: u64, length: usize, wait: bool) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd;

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

#[cfg(not(target_os = "linux"))]
pub(super) fn read_once(_: &File, _offset: u64, _length: usize, _wait: bool) -> Option<Vec<u8>> {
    None
}

#[cfg(unix)]
fn read_at(handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;

    let mut chunk = vec![0; length];
    handle.read_exact_at(&mut chunk, offset)?;
    Ok(chunk)
}

#[cfg(windows)]
fn read_at(handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    use std::os::windows::fs::FileExt;

    let mut chunk = vec![0; length];
    let mut filled = 0;
    while filled < length {
        let at = offset + u64::try_from(filled).unwrap_or(u64::MAX);
        match handle.seek_read(&mut chunk[filled..], at)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => filled += read,
        }
    }
    Ok(chunk)
}

#[cfg(not(any(unix, windows)))]
fn read_at(mut handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut chunk = Vec::with_capacity(length);
    handle.seek(SeekFrom::Start(offset))?;
    let wanted = u64::try_from(length).unwrap_or(u64::MAX);
    if handle.take(wanted).read_to_end(&mut chunk)? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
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
            if read.is_empty() {
                let reading = read_some(&handle, sent, size, available - sent, &mut prefetched);
                read = match reading.await {
                    Ok(read) => read.into(),
                    Err(error) => {
                        warn!(
                            "Could not read back a file that is being fetched from upstream: {error}"
                        );
                        return;
                    }
                };
            }
            let chunk = read.split_to(size.min(read.len()));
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
    use std::io::{Seek, SeekFrom, Write};

    use hath_protocol::settings::Settings;
    use hath_protocol::sign::sha1_hex;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;
    use crate::http::server::body::Body;
    use crate::http::server::body::tests::next;

    fn cache_with(claimed: &str, actual: &str) -> (TempDir, Arc<Cache>, HvFile) {
        let dir = tempfile::tempdir().unwrap();
        let fileid = format!("{}-{}-jpg", sha1_hex(claimed), claimed.len());
        let file = HvFile::parse(&fileid).unwrap();
        let path = file.local_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, actual).unwrap();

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

    fn relaying(handle: &Arc<File>, progress: watch::Receiver<u64>) -> Body {
        let relayed = Relayed { handle: handle.clone(), progress };
        Body::stream(Vec::new(), &Arc::default(), |sink| send_relay(sink, relayed, 10))
    }

    /// 像连接那样把正文取到头，或者取满 limit 块就不再要了。
    async fn collect(mut body: Body, limit: usize) -> Vec<u8> {
        let mut received = Vec::new();
        for _ in 0..limit {
            let Some(chunk) = next(&mut body).await else {
                break;
            };
            received.extend_from_slice(&chunk);
        }
        received
    }

    #[tokio::test]
    async fn reading_chunks_and_shared_handles() {
        let dir = tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap())
            .unwrap_or_else(|_| tempfile::tempdir().unwrap());
        let path = dir.path().join("file");
        fs::write(&path, "0123456789").unwrap();
        let handle = Arc::new(File::open(&path).unwrap());

        assert_eq!(read_at(&handle, 3, 4).unwrap(), b"3456");
        assert_eq!(read_at(&handle, 0, 10).unwrap(), b"0123456789");
        assert_eq!(read_at(&handle, 10, 0).unwrap(), b"");
        assert_eq!(read_at(&handle, 8, 4).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        for wait in [false, true] {
            if let Some(chunk) = read_once(&handle, 3, 4, wait) {
                assert_eq!(chunk, b"3456");
            }
            assert_eq!(read_once(&handle, 8, 4, wait), None);
        }

        // 页缓存里现成的只取要的那一块；取不到才到阻塞线程上多读几块，但不越过 available
        let mut prefetched = u64::MAX;
        let read = read_some(&handle, 3, 2, 7, &mut prefetched).await.unwrap();
        assert!(read == b"34" || read == b"3456789", "{read:?}");
        let read = read_some(&handle, 3, 2, 4, &mut prefetched).await.unwrap();
        assert!(read == b"34" || read == b"3456", "{read:?}");

        // 这时才请内核预读，同一段里不再请第二次
        let mut prefetched = 0;
        let beyond = read_some(&handle, 8, 4, 4, &mut prefetched).await;
        assert_eq!(beyond.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(prefetched, 8 + PREFETCH);
        assert!(read_some(&handle, 9, 4, 4, &mut prefetched).await.is_err());
        assert_eq!(prefetched, 8 + PREFETCH);

        let reads: Vec<_> = (0..8u8)
            .map(|offset| {
                let handle = handle.clone();
                tokio::spawn(async move {
                    (offset, read_some(&handle, offset.into(), 2, 2, &mut { u64::MAX }).await)
                })
            })
            .collect();
        for read in reads {
            let (offset, chunk) = read.await.unwrap();
            assert_eq!(chunk.unwrap(), [b'0' + offset, b'1' + offset]);
        }
    }

    #[tokio::test]
    async fn send_file_verification_and_error_paths() {
        // 连接拿到最后一块就不再来要：损坏的文件这时已经删掉了
        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(collect(sending(&cache, file, true), 1).await, b"0123456780");
        assert!(!file.local_path(dir.path()).exists());
        assert_eq!(cache.count(), 0);

        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        assert_eq!(collect(sending(&cache, file, true), usize::MAX).await, b"0123456789");
        assert!(file.local_path(dir.path()).exists());

        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(collect(sending(&cache, file, false), usize::MAX).await, b"0123456780");
        assert!(file.local_path(dir.path()).exists());

        // 没发完就断开的，散列没算全，不删
        let chunks = BATCH + 2;
        let (claimed, actual) = ("a".repeat(chunks * MAX_CHUNK), "b".repeat(chunks * MAX_CHUNK));
        let (dir, cache, file) = cache_with(&claimed, &actual);
        let got = collect(sending(&cache, file, true), chunks - 1).await;
        assert_eq!(got.len(), (chunks - 1) * MAX_CHUNK);
        assert!(file.local_path(dir.path()).exists());

        // 缓存文件被截断时，读出错并中止发送
        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        let body = sending(&cache, file, false);
        fs::write(file.local_path(dir.path()), "0123").unwrap();
        assert_eq!(collect(body, usize::MAX).await, b"");
        assert!(file.local_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn no_more_than_a_batch_is_read_before_it_is_asked_for() {
        let content = "a".repeat((BATCH + 2) * MAX_CHUNK);
        let (dir, cache, file) = cache_with(&content, &content);
        let mut body = sending(&cache, file, false);
        let mut received = next(&mut body).await.unwrap().to_vec();

        // 取走第一块时，最多读到了第 BATCH 块为止：此后那一块这时改掉，发出去的就是改过的
        let mut on_disk =
            fs::OpenOptions::new().write(true).open(file.local_path(dir.path())).unwrap();
        on_disk.seek(SeekFrom::Start(u64::try_from(BATCH * MAX_CHUNK).unwrap())).unwrap();
        on_disk.write_all("b".repeat(MAX_CHUNK).as_bytes()).unwrap();

        received.extend(collect(body, usize::MAX).await);
        let expected =
            ["a".repeat(BATCH * MAX_CHUNK), "b".repeat(MAX_CHUNK), "a".repeat(MAX_CHUNK)];
        assert_eq!(received, expected.concat().as_bytes());
    }

    #[tokio::test]
    async fn send_relay_and_send_random_handle_completion_and_drop() {
        let length = 2 * MAX_CHUNK + 5;
        let mut random = Body::stream(Vec::new(), &Arc::default(), |sink| {
            send_random(sink, u64::try_from(length).unwrap())
        });
        let mut lengths = Vec::new();
        while let Some(chunk) = next(&mut random).await {
            lengths.push(chunk.len());
        }
        assert_eq!(lengths, [MAX_CHUNK, MAX_CHUNK, 5]);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay");
        fs::write(&path, "0123").unwrap();
        let handle = Arc::new(File::open(&path).unwrap());

        // 上游还没写出什么就失败了（progress 关闭）：正文就此结束
        let (progress, watching) = watch::channel(0u64);
        drop(progress);
        assert_eq!(collect(relaying(&handle, watching), usize::MAX).await, b"");

        // 写出一段之后失败：已经写出的照发，然后结束
        let (progress, watching) = watch::channel(4u64);
        let mut body = relaying(&handle, watching);
        assert_eq!(next(&mut body).await.unwrap(), "0123");
        drop(progress);
        assert_eq!(next(&mut body).await, None);

        // 说是写出了 10 字节，文件里却只有 4 字节：读出错，结束
        let (progress, watching) = watch::channel(10u64);
        assert_eq!(collect(relaying(&handle, watching), usize::MAX).await, b"");
        drop(progress);
    }
}
