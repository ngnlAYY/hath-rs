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

async fn read_chunk(
    handle: File,
    offset: u64,
    length: usize,
    ahead: u64,
) -> io::Result<(File, Vec<u8>)> {
    if let Some(chunk) = read_cached(&handle, offset, length) {
        return Ok((handle, chunk));
    }
    blocking(move || {
        prefetch(&handle, offset, ahead.min(PREFETCH));
        let chunk = read_at(&handle, offset, length)?;
        Ok((handle, chunk))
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

/// 若从 offset 起的 length 字节已完整位于页缓存中，则无阻塞直接读出；否则返回 None。
#[cfg(target_os = "linux")]
pub(super) fn read_cached(handle: &File, offset: u64, length: usize) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd;

    let mut chunk = Vec::<u8>::with_capacity(length);
    let target = libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: length };
    let offset = libc::off_t::try_from(offset).ok()?;
    // SAFETY: target 指向 chunk 的已分配未初始化容量，调用期间独占；内核只写不读。
    let read = unsafe {
        libc::preadv2(handle.as_raw_fd(), &raw const target, 1, offset, libc::RWF_NOWAIT)
    };
    if usize::try_from(read).ok()? != length {
        return None;
    }
    // SAFETY: 上面已确认内核恰好写入了 length 个字节。
    unsafe { chunk.set_len(length) };
    Some(chunk)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_cached(_handle: &File, _offset: u64, _length: usize) -> Option<Vec<u8>> {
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
    let mut sent = 0;
    while sent < length {
        let news = progress.wait_for(|&written| written > sent);
        let available = match tokio::time::timeout(RELAY_STALL, news).await {
            Ok(Ok(written)) => *written,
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

async fn read_shared(handle: &Arc<File>, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    if let Some(chunk) = read_cached(handle, offset, length) {
        return Ok(chunk);
    }
    let handle = handle.clone();
    blocking(move || read_at(&handle, offset, length)).await
}

pub(crate) async fn send_random(sink: Sink, length: u64) {
    let noise = noise_block();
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
    use std::io::{Seek, SeekFrom, Write};

    use hath_protocol::settings::Settings;
    use hath_protocol::sign::sha1_hex;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;
    use crate::http::server::body::CHANNEL_CAPACITY;
    use crate::http::server::{Session, body};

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

    #[tokio::test]
    async fn reading_chunks_and_shared_handles() {
        let dir = tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap())
            .unwrap_or_else(|_| tempfile::tempdir().unwrap());
        let path = dir.path().join("file");
        fs::write(&path, "0123456789").unwrap();
        let handle = File::open(&path).unwrap();

        assert_eq!(read_at(&handle, 3, 4).unwrap(), b"3456");
        assert_eq!(read_at(&handle, 0, 10).unwrap(), b"0123456789");
        assert_eq!(read_at(&handle, 10, 0).unwrap(), b"");
        assert_eq!(read_at(&handle, 8, 4).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        if let Some(chunk) = read_cached(&handle, 3, 4) {
            assert_eq!(chunk, b"3456");
        }
        assert_eq!(read_cached(&handle, 8, 4), None);

        let (handle, chunk) = read_chunk(handle, 3, 4, 4).await.unwrap();
        assert_eq!(chunk, b"3456");
        assert_eq!(
            read_chunk(handle, 8, 4, 4).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let shared = Arc::new(File::open(&path).unwrap());
        let reads: Vec<_> = (0..8u8)
            .map(|offset| {
                let shared = shared.clone();
                tokio::spawn(async move { (offset, read_shared(&shared, offset.into(), 2).await) })
            })
            .collect();
        for read in reads {
            let (offset, chunk) = read.await.unwrap();
            assert_eq!(chunk.unwrap(), [b'0' + offset, b'1' + offset]);
        }
        assert_eq!(
            read_shared(&shared, 8, 4).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn send_file_verification_and_error_paths() {
        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(deliver(&cache, file, true, usize::MAX).await, b"0123456780");
        assert!(!file.local_path(dir.path()).exists());
        assert_eq!(cache.count(), 0);

        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        assert_eq!(deliver(&cache, file, true, usize::MAX).await, b"0123456789");
        assert!(file.local_path(dir.path()).exists());

        let (dir, cache, file) = cache_with("0123456789", "0123456780");
        assert_eq!(deliver(&cache, file, false, usize::MAX).await, b"0123456780");
        assert!(file.local_path(dir.path()).exists());

        let total_chunks = CHANNEL_CAPACITY + 2;
        let (claimed, actual) =
            ("a".repeat(total_chunks * MAX_CHUNK), "b".repeat(total_chunks * MAX_CHUNK));
        let (dir, cache, file) = cache_with(&claimed, &actual);
        assert_eq!(deliver(&cache, file, true, 1).await.len(), MAX_CHUNK);
        assert!(file.local_path(dir.path()).exists());

        // 缓存文件被截断时，读出错并中止发送
        let (dir, cache, file) = cache_with("0123456789", "0123456789");
        let (handle, _) = cache.open_file(&file).unwrap().unwrap();
        fs::write(file.local_path(dir.path()), "0123").unwrap();
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        send_file(sink, handle, file, 0..10, false, cache.clone()).await;
        assert!(receiver.recv().await.is_none());
        assert!(file.local_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn a_chunk_is_not_read_before_its_turn_has_come() {
        let total_chunks = CHANNEL_CAPACITY + 1;
        let content = "a".repeat(total_chunks * MAX_CHUNK);
        let (dir, cache, file) = cache_with(&content, &content);
        let (handle, _) = cache.open_file(&file).unwrap().unwrap();
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        let span = 0..u64::from(file.size());
        let sending = tokio::spawn(send_file(sink, handle, file, span, false, cache.clone()));

        while receiver.len() < CHANNEL_CAPACITY {
            tokio::task::yield_now().await;
        }
        // send_file 在读下一块前须等 sink.turn()，此刻第 total_chunks 块尚未读出
        tokio::task::yield_now().await;
        let mut on_disk =
            fs::OpenOptions::new().write(true).open(file.local_path(dir.path())).unwrap();
        on_disk
            .seek(SeekFrom::Start(u64::try_from(CHANNEL_CAPACITY * MAX_CHUNK).unwrap()))
            .unwrap();
        on_disk.write_all("b".repeat(MAX_CHUNK).as_bytes()).unwrap();

        let mut received = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            received.extend_from_slice(&chunk);
        }
        sending.await.unwrap();
        let mut expected = "a".repeat(CHANNEL_CAPACITY * MAX_CHUNK);
        expected.push_str(&"b".repeat(MAX_CHUNK));
        assert_eq!(received, expected.as_bytes());
    }

    #[tokio::test]
    async fn send_relay_and_send_random_handle_completion_and_drop() {
        let (sink, mut receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        let length = 2 * MAX_CHUNK + 5;
        tokio::spawn(send_random(sink, u64::try_from(length).unwrap()));
        let mut lengths = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            lengths.push(chunk.len());
        }
        assert_eq!(lengths, [MAX_CHUNK, MAX_CHUNK, 5]);

        // 对端提前断开时 send_random 立即结束
        let (sink, receiver) = body::channel(Vec::new(), Arc::new(Session::default()));
        drop(receiver);
        send_random(sink, 100).await;

        // 上游失败（progress 关闭）、对端断开、以及文件读错时 send_relay 正常退出
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay");
        fs::write(&path, "0123").unwrap();
        let handle = Arc::new(File::open(&path).unwrap());

        let (progress, watching) = watch::channel(0u64);
        let (sink, mut rx) = body::channel(Vec::new(), Arc::new(Session::default()));
        drop(progress);
        send_relay(sink, Relayed { handle: handle.clone(), progress: watching }, 10).await;
        assert!(rx.recv().await.is_none());

        let (progress, watching) = watch::channel(4u64);
        let (sink, rx) = body::channel(Vec::new(), Arc::new(Session::default()));
        drop(rx);
        send_relay(sink, Relayed { handle: handle.clone(), progress: watching }, 10).await;
        drop(progress);

        let (progress, watching) = watch::channel(10u64);
        let (sink, mut rx) = body::channel(Vec::new(), Arc::new(Session::default()));
        send_relay(sink, Relayed { handle, progress: watching }, 10).await;
        assert!(rx.recv().await.is_none());
        drop(progress);
    }
}
