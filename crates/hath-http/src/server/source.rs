//! 流式正文的来源：缓存里的文件、正在从上游下载的文件，以及测速用的随机数据。

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use hath_cache::Cache;
use hath_protocol::hvfile::HvFile;
use hyper::body::Bytes;
use tracing::{debug, warn};

use super::blocking;
use super::body::Sink;
use super::relay::Relayed;
use crate::throttle::MAX_CHUNK;

/// 转发上游的文件时，这么久等不到新的数据就放弃。
const RELAY_STALL: Duration = Duration::from_secs(30);

/// 要等磁盘的时候，请内核一并读进来多少：要送的那一段剩下的部分，最多这么多。缓存里的文件
/// 大多比它小，一次就要齐了。
const PREFETCH: u64 = 2 * 1024 * 1024;

/// 接下来这一块的字节数。
fn next_length(remaining: u64, chunk_size: usize) -> usize {
    usize::try_from(remaining).map_or(chunk_size, |remaining| remaining.min(chunk_size))
}

/// 把缓存里的一个文件的 span 这一段送出去。verify 时边送边算 SHA-1：都送出去之后发现内容
/// 不对，就把文件从缓存里删掉，下次有人要时重新向上游取。所以只有 span 是整个文件时才能 verify。
pub(crate) async fn send_file(
    sink: Sink,
    mut handle: File,
    file: HvFile,
    span: Range<u64>,
    verify: bool,
    cache: Arc<Cache>,
) {
    let mut digest = verify.then(|| Context::new(&SHA1_FOR_LEGACY_USE_ONLY));
    let mut remaining = span.end - span.start;
    while remaining > 0 {
        let length = next_length(remaining, sink.chunk_size());
        let Some(turn) = sink.turn(length).await else {
            return;
        };
        let chunk = match read_chunk(handle, span.end - remaining, length, remaining).await {
            Ok((returned, chunk)) => {
                handle = returned;
                chunk
            }
            Err(error) => {
                warn!("Could not read {file} from the cache: {error}");
                return;
            }
        };
        if let Some(digest) = &mut digest {
            digest.update(&chunk);
        }
        remaining -= u64::try_from(chunk.len()).unwrap_or(remaining);
        turn.send(chunk.into());
    }
    if digest.is_some_and(|digest| digest.finish().as_ref() != file.hash()) {
        warn!(
            "{file} turned out to be corrupt while it was being sent; deleting it from the cache."
        );
        if let Err(error) = blocking(move || cache.delete(&file)).await {
            warn!("Could not delete the corrupt file {file}: {error}");
        }
    }
}

/// 从 handle 的 offset 处读出 length 个字节，读完把句柄交回来。ahead 是从 offset 起还要送的
/// 字节数，这一块也算在里面。
async fn read_chunk(
    mut handle: File,
    offset: u64,
    length: usize,
    ahead: u64,
) -> io::Result<(File, Vec<u8>)> {
    // 要的这一块多半就在页缓存里，拿来用不着等：那就不必为它进一趟阻塞线程池
    if let Some(chunk) = read_cached(&handle, offset, length) {
        return Ok((handle, chunk));
    }
    blocking(move || {
        prefetch(&handle, offset, ahead.min(PREFETCH));
        let chunk = read_at(&mut handle, offset, length)?;
        Ok((handle, chunk))
    })
    .await
}

/// 请内核把 handle 从 offset 起的 length 个字节读进页缓存，不等它读完。冷文件不这么做的话，
/// 内核每回只预读 128 KiB 上下，几个访客同时读不同的冷文件时，机械盘的磁头在它们之间来回跑；
/// 一次要齐了，块层能把它合成几个大的读。只是个提示：不理会它的文件系统（ZFS 有自己的预读，
/// tmpfs 本来就在内存里）照常读。
#[cfg(target_os = "linux")]
fn prefetch(handle: &File, offset: u64, length: u64) {
    use std::os::fd::AsRawFd;

    let (Ok(offset), Ok(length)) = (libc::off_t::try_from(offset), libc::off_t::try_from(length))
    else {
        return;
    };
    // SAFETY: 只是对一个打开着的描述符提建议，不经手内存。
    let failed = unsafe {
        libc::posix_fadvise(handle.as_raw_fd(), offset, length, libc::POSIX_FADV_WILLNEED)
    };
    if failed != 0 {
        debug!("Could not ask for read-ahead: {}", io::Error::from_raw_os_error(failed));
    }
}

/// 别的系统上不提这个建议。
#[cfg(not(target_os = "linux"))]
fn prefetch(_handle: &File, _offset: u64, _length: u64) {}

/// handle 从 offset 起的 length 个字节在页缓存里是现成的，就拿出来；要等磁盘才读得全的不等，
/// 交给 read_at。文件系统不认这种读法时（tmpfs、overlayfs）也交给它。
#[cfg(target_os = "linux")]
fn read_cached(handle: &File, offset: u64, length: usize) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd;

    // 同 read_at 一样，读进还没有初始化的容量里
    let mut chunk = Vec::<u8>::with_capacity(length);
    let target = libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: length };
    let offset = libc::off_t::try_from(offset).ok()?;
    // SAFETY: target 指着 chunk 自己的 length 个字节的容量，调用期间没有别人碰它；内核只往里写。
    let read = unsafe {
        libc::preadv2(handle.as_raw_fd(), &raw const target, 1, offset, libc::RWF_NOWAIT)
    };
    // 只读到前一半的不要：剩下的反正要等，整块都交给 read_at
    if usize::try_from(read).ok()? != length {
        return None;
    }
    // SAFETY: 上面核对过，这 length 个字节内核都写上了。
    unsafe { chunk.set_len(length) };
    Some(chunk)
}

/// 别的系统上没有不等磁盘的读法：都交给 read_at。
#[cfg(not(target_os = "linux"))]
fn read_cached(_handle: &File, _offset: u64, _length: usize) -> Option<Vec<u8>> {
    None
}

/// 从 handle 的 offset 处读出 length 个字节，直接读进要送出去的那一块里。经 tokio 的文件来读
/// 的话，每个打开的文件自己还要留一份同样大的缓冲，数据多拷一遍，定位和读也各要进一趟阻塞
/// 线程池。
fn read_at(handle: &mut File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    // 读进还没有初始化的容量里：先清零再盖掉是白花一遍工夫
    let mut chunk = Vec::with_capacity(length);
    handle.seek(SeekFrom::Start(offset))?;
    let wanted = u64::try_from(length).unwrap_or(u64::MAX);
    if handle.by_ref().take(wanted).read_to_end(&mut chunk)? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(chunk)
}

/// 把正在从上游下载的文件转给请求方：下载任务写到哪里，就送到哪里。
pub(crate) async fn send_relay(sink: Sink, relayed: Relayed, length: u64) {
    let Relayed { handle, mut progress } = relayed;
    let mut sent = 0;
    while sent < length {
        let news = progress.wait_for(|&written| written > sent);
        let available = match tokio::time::timeout(RELAY_STALL, news).await {
            Ok(Ok(written)) => *written,
            // 下载失败了，或者上游太久没有新数据：正文发不全，连接会被掐断
            _ => return,
        };
        while sent < available {
            let size = next_length(available - sent, sink.chunk_size());
            let Some(turn) = sink.turn(size).await else {
                return;
            };
            let chunk = match read_shared(&handle, sent, size).await {
                Ok(chunk) => chunk,
                Err(error) => {
                    warn!(
                        "Could not read back a file that is being fetched from upstream: {error}"
                    );
                    return;
                }
            };
            sent += u64::try_from(chunk.len()).unwrap_or(length);
            turn.send(chunk.into());
        }
    }
}

/// 从几个请求共用的 handle 的 offset 处读出 length 个字节。下载任务刚写下的数据多半还在页缓存
/// 里，那就在处理连接的线程上直接取；要等磁盘的才交给阻塞线程池。
async fn read_shared(handle: &Arc<File>, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    if let Some(chunk) = read_cached(handle, offset, length) {
        return Ok(chunk);
    }
    let handle = handle.clone();
    blocking(move || read_exact_at(&handle, offset, length)).await
}

/// 从 handle 的 offset 处读出 length 个字节，不动句柄的读写位置：几个请求同时读同一个句柄，
/// 用不着锁。
#[cfg(unix)]
fn read_exact_at(handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;

    let mut chunk = vec![0; length];
    handle.read_exact_at(&mut chunk, offset)?;
    Ok(chunk)
}

/// 同上。Windows 的按位置读一次可能只读到一部分，读到够为止。
#[cfg(windows)]
fn read_exact_at(handle: &File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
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

/// 送出 length 个字节的随机数据。
pub(crate) async fn send_random(sink: Sink, length: u64) {
    let mut noise = vec![0; MAX_CHUNK];
    fastrand::fill(&mut noise);
    let noise = Bytes::from(noise);
    let mut remaining = length;
    while remaining > 0 {
        let chunk = noise.slice(..next_length(remaining, sink.chunk_size()));
        let Some(turn) = sink.turn(chunk.len()).await else {
            return;
        };
        remaining -= u64::try_from(chunk.len()).unwrap_or(remaining);
        turn.send(chunk);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use hath_protocol::settings::Settings;
    use hath_protocol::sign::sha1_hex;
    use tempfile::TempDir;

    use super::*;
    use crate::server::{Session, body};

    /// 一个缓存，里面只有一个文件：它的名字说内容是 claimed，实际内容是 actual。
    fn cache_with(claimed: &str, actual: &str) -> (TempDir, Arc<Cache>, HvFile) {
        let dir = tempfile::tempdir().unwrap();
        let fileid = format!("{}-{}-jpg", sha1_hex(claimed), claimed.len());
        let file = HvFile::parse(&fileid).unwrap();
        let path = file.local_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, actual).unwrap();

        let mut settings = Settings::default();
        let range = format!("{:04x}", file.static_range());
        settings.apply("static_ranges", &range).unwrap();
        let cache = Arc::new(Cache::open(dir.path(), &settings).unwrap());
        (dir, cache, file)
    }

    /// 把文件送给一个只肯收 limit 块数据的对端，返回它收到的内容。
    async fn deliver(cache: &Arc<Cache>, file: HvFile, verify: bool, limit: usize) -> Vec<u8> {
        let (handle, _) = cache.open_file(&file).unwrap().unwrap();
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        let span = 0..u64::from(file.size());
        let sending = tokio::spawn(send_file(sink, handle, file, span, verify, cache.clone()));
        let mut received = Vec::new();
        for _ in 0..limit {
            let Some(chunk) = receiver.recv().await else {
                break;
            };
            received.extend_from_slice(&chunk);
        }
        drop(receiver);
        sending.await.unwrap();
        received
    }

    #[test]
    fn a_span_is_read_from_where_it_starts_and_a_file_that_ends_early_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, "0123456789").unwrap();
        let mut handle = File::open(&path).unwrap();

        assert_eq!(read_at(&mut handle, 3, 4).unwrap(), b"3456");
        // 不是接着上一回读到的地方：每一回都从说的那个位置起
        assert_eq!(read_at(&mut handle, 0, 10).unwrap(), b"0123456789");
        assert_eq!(read_at(&mut handle, 10, 0).unwrap(), b"");
        let error = read_at(&mut handle, 8, 4).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn only_a_whole_chunk_is_taken_from_the_page_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, "0123456789").unwrap();
        let handle = File::open(&path).unwrap();

        // 刚写下的文件还在页缓存里。文件系统不认不等磁盘的读法时（tmpfs）什么也拿不到，那不算错
        if let Some(chunk) = read_cached(&handle, 3, 4) {
            assert_eq!(chunk, b"3456");
        }
        // 文件到头了、读不全的，不算现成
        assert_eq!(read_cached(&handle, 8, 4), None);

        // 现成不现成，读出来的都一样
        let (handle, chunk) = read_chunk(handle, 3, 4, 4).await.unwrap();
        assert_eq!(chunk, b"3456");
        let error = read_chunk(handle, 8, 4, 4).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn requests_sharing_a_handle_each_read_from_where_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, "0123456789").unwrap();
        let handle = Arc::new(File::open(&path).unwrap());

        // 几个请求同时读同一个句柄，谁也不挪别人的位置
        let reads: Vec<_> = (0..8u8)
            .map(|offset| {
                let handle = handle.clone();
                tokio::spawn(async move { (offset, read_shared(&handle, offset.into(), 2).await) })
            })
            .collect();
        for read in reads {
            let (offset, chunk) = read.await.unwrap();
            assert_eq!(chunk.unwrap(), [b'0' + offset, b'1' + offset]);
        }
        let error = read_shared(&handle, 8, 4).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_corrupt_file_is_deleted_once_it_has_been_sent() {
        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(deliver(&cache, file, true, usize::MAX).await, b"0123456780");
        assert!(!file.local_path(dir.path()).exists());
        assert_eq!(cache.count(), 0);
    }

    #[tokio::test]
    async fn an_intact_file_stays() {
        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        assert_eq!(deliver(&cache, file, true, usize::MAX).await, b"0123456789");
        assert!(file.local_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn corruption_goes_unnoticed_without_verification() {
        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(deliver(&cache, file, false, usize::MAX).await, b"0123456780");
        assert!(file.local_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn a_file_that_was_not_sent_in_full_is_not_judged() {
        let (claimed, actual) = ("a".repeat(3 * MAX_CHUNK), "b".repeat(3 * MAX_CHUNK));
        let (dir, cache, file) = cache_with(&claimed, &actual);
        assert_eq!(deliver(&cache, file, true, 1).await.len(), MAX_CHUNK);
        assert!(file.local_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn a_chunk_is_not_read_before_its_turn_has_come() {
        let content = "a".repeat(2 * MAX_CHUNK);
        let (dir, cache, file) = cache_with(&content, &content);
        let (handle, _) = cache.open_file(&file).unwrap().unwrap();
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        let span = 0..u64::from(file.size());
        let sending = tokio::spawn(send_file(sink, handle, file, span, false, cache.clone()));

        // 对端先不收：第一块进了通道就没有地方了，第二块还轮不上
        while receiver.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // 这时候把文件的后一半换掉：第二块要是已经读在手里了，送出去的就还是原来的内容
        let mut on_disk =
            fs::OpenOptions::new().write(true).open(file.local_path(dir.path())).unwrap();
        on_disk.seek(SeekFrom::Start(u64::try_from(MAX_CHUNK).unwrap())).unwrap();
        on_disk.write_all("b".repeat(MAX_CHUNK).as_bytes()).unwrap();

        let mut received = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            received.extend_from_slice(&chunk);
        }
        sending.await.unwrap();
        assert_eq!(received, ["a".repeat(MAX_CHUNK), "b".repeat(MAX_CHUNK)].concat().as_bytes());
    }

    #[tokio::test]
    async fn random_data_has_the_requested_length() {
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        let length = 2 * MAX_CHUNK + 5;
        tokio::spawn(send_random(sink, u64::try_from(length).unwrap()));
        let mut lengths = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            lengths.push(chunk.len());
        }
        assert_eq!(lengths, [MAX_CHUNK, MAX_CHUNK, 5]);
    }
}
