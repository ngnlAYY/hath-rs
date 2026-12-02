//! 日志：打到控制台，同时写进日志目录下的 log_out 和 log_err。对应官方客户端的 Out。

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use tracing::level_filters::LevelFilter;
use tracing::{Metadata, error, warn};
use tracing_subscriber::filter::{FilterExt, FilterFn, Targets, filter_fn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry, fmt, reload};

/// log_out 里写满这么多条就换一个新的，与官方客户端一致。
const OUT_LIMIT: u32 = 100_000;

/// log_err 里写满这么多条就换一个新的，与官方客户端一致。
const ERR_LIMIT: u32 = 10_000;

/// 这个程序自己的几个 crate，名字都以它开头。
const OWN: &str = "hath_";

/// 一个日志文件。写满 limit 条就换一个新的，原来的改名为 .old 留着。每一条都直接落进
/// 文件，不攒着：进程怎么结束都丢不了。
struct LogFile {
    limit: u32,
    /// 为 false 时什么也不写：要进这个文件的记录在过滤那一步就拦下了，见 switch。
    enabled: AtomicBool,
    /// 还没有 open 时是 None。
    open: Mutex<Option<Open>>,
}

struct Open {
    path: PathBuf,
    file: File,
    /// 这个文件里已经写了多少条。
    written: u32,
}

impl LogFile {
    fn new(limit: u32) -> Self {
        Self { limit, enabled: AtomicBool::new(true), open: Mutex::new(None) }
    }

    /// 开始往 path 里写。
    fn open(&self, path: PathBuf) -> io::Result<()> {
        let file = start(&path)?;
        *self.open.lock() = Some(Open { path, file, written: 0 });
        Ok(())
    }
}

/// 把 path 上原有的日志改名为 .old，再开一个新的。
fn start(path: &Path) -> io::Result<File> {
    let mut old = OsString::from(path);
    old.push(".old");
    match fs::rename(path, old) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    File::create(path)
}

/// 日志的每一条是一次写进来的。
impl Write for &LogFile {
    fn write(&mut self, entry: &[u8]) -> io::Result<usize> {
        let mut open = self.open.lock();
        let Some(open) = open.as_mut() else {
            return Ok(entry.len());
        };
        if open.written >= self.limit {
            open.file = start(&open.path)?;
            open.written = 0;
        }
        open.file.write_all(entry)?;
        open.written += 1;
        Ok(entry.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 装好的日志输出，和它的几个开关。
pub(crate) struct Logs {
    out: Arc<LogFile>,
    err: Arc<LogFile>,
    console: reload::Handle<LevelFilter, Registry>,
}

/// 装上全局的日志输出。这时只打到控制台，open 之后才往文件里写。
pub(crate) fn init() -> Logs {
    let out = Arc::new(LogFile::new(OUT_LIMIT));
    let err = Arc::new(LogFile::new(ERR_LIMIT));
    let (shown, console) = reload::Layer::new(LevelFilter::INFO);
    let ansi = io::stdout().is_terminal();
    tracing_subscriber::registry()
        .with(fmt::layer().with_ansi(ansi).with_filter(shown))
        // 与官方客户端一样：调试信息只进文件，警告和错误另外再记一份
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(out.clone())
                .with_filter(recorded().and(switch(out.clone()))),
        )
        .with(fmt::layer().with_ansi(false).with_writer(err.clone()).with_filter(LevelFilter::WARN))
        .init();
    record_panics();
    Logs { out, err, console }
}

/// log_out 里记什么：调试信息只要这个程序自己的，依赖的库的从平常的那一级记起。库的调试
/// 信息是给开发它的人看的，量又大（quinn 的每条连接每动一下都有一条），而只要有一处要，
/// 它们每一条就都得先造出来。
fn recorded() -> Targets {
    Targets::new().with_default(LevelFilter::INFO).with_target(OWN, LevelFilter::DEBUG)
}

/// 文件关着的时候，要进它的记录连格式化都省了，不是格式化好了再丢掉：每个请求都有一条要进
/// log_out 的记录。
fn switch(log: Arc<LogFile>) -> FilterFn<impl Fn(&Metadata<'_>) -> bool> {
    filter_fn(move |_| log.enabled.load(Ordering::Relaxed))
}

/// 程序里哪一处出了岔子（panic），除了照旧打在 stderr 上，也记进日志：只看日志文件的人，也
/// 看得到是哪一行、说了什么。
fn record_panics() {
    let print = panic::take_hook();
    panic::set_hook(Box::new(move |panic| {
        let place =
            panic.location().map_or_else(|| "an unknown place".to_owned(), ToString::to_string);
        let said = panic.payload_as_str().unwrap_or("nothing");
        error!("Internal error (a panic) at {place}: {said}");
        print(panic);
    }));
}

impl Logs {
    /// 开始往 dir 下的 log_out 和 log_err 里写；上一次运行留下的改名为 .old。
    pub(crate) fn open(&self, dir: &Path) -> io::Result<()> {
        self.err.open(dir.join("log_err"))?;
        self.out.open(dir.join("log_out"))
    }

    /// 让控制台安静些：quiet 每加一，就再略去一级。0 是照常，3 和以上什么也不打。
    pub(crate) fn quiet(&self, quiet: u8) {
        let shown = match quiet {
            0 => LevelFilter::INFO,
            1 => LevelFilter::WARN,
            2 => LevelFilter::ERROR,
            _ => LevelFilter::OFF,
        };
        if let Err(error) = self.console.reload(shown) {
            warn!("Could not change what the console shows: {error}");
        }
    }

    /// log_out 写还是不写。log_err 不归它管：出了岔子总要留下记录。
    pub(crate) fn write_out(&self, enabled: bool) {
        self.out.enabled.store(enabled, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(mut log: &LogFile, entries: &[&str]) {
        for entry in entries {
            log.write_all(entry.as_bytes()).unwrap();
        }
    }

    #[test]
    fn nothing_is_written_until_the_file_is_opened() {
        let log = LogFile::new(10);

        write(&log, &["early\n"]);

        let dir = tempfile::tempdir().unwrap();
        log.open(dir.path().join("log_out")).unwrap();
        write(&log, &["late\n"]);
        assert_eq!(fs::read_to_string(dir.path().join("log_out")).unwrap(), "late\n");
    }

    #[test]
    fn the_log_of_the_last_run_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log_out");
        fs::write(&path, "last run\n").unwrap();
        fs::write(dir.path().join("log_out.old"), "the run before\n").unwrap();
        let log = LogFile::new(10);

        log.open(path.clone()).unwrap();
        write(&log, &["this run\n"]);

        assert_eq!(fs::read_to_string(&path).unwrap(), "this run\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_out.old")).unwrap(), "last run\n");
    }

    #[test]
    fn a_full_file_is_set_aside_and_a_new_one_begun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log_err");
        let log = LogFile::new(2);
        log.open(path.clone()).unwrap();

        write(&log, &["1\n", "2\n", "3\n"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "3\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_err.old")).unwrap(), "1\n2\n");

        write(&log, &["4\n", "5\n"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "5\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_err.old")).unwrap(), "3\n4\n");
    }

    #[test]
    fn a_panic_is_written_to_the_log_with_its_place_and_what_it_said() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(LogFile::new(10));
        log.open(dir.path().join("log_err")).unwrap();
        let logging =
            tracing_subscriber::registry().with(fmt::layer().with_ansi(false).with_writer(log));
        record_panics();

        tracing::subscriber::with_default(logging, || {
            let broke = panic::catch_unwind(|| panic!("the roof fell in"));
            assert!(broke.is_err());
        });

        let written = fs::read_to_string(dir.path().join("log_err")).unwrap();
        assert!(written.contains("ERROR"), "{written}");
        let place = format!("at {}:", file!());
        assert!(written.contains(&place) && written.contains(": the roof fell in"), "{written}");
    }

    #[test]
    fn of_what_the_libraries_say_the_details_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(LogFile::new(10));
        log.open(dir.path().join("log_out")).unwrap();
        let logging = tracing_subscriber::registry()
            .with(fmt::layer().with_ansi(false).with_writer(log).with_filter(recorded()));

        tracing::subscriber::with_default(logging, || {
            tracing::debug!("ours, in detail");
            tracing::debug!(target: "hath_cache::store", "from another crate of ours, in detail");
            tracing::debug!(target: "quinn_proto::connection", "theirs, in detail");
            tracing::info!(target: "quinn_proto::connection", "theirs, in passing");
            tracing::warn!(target: "rustls::conn", "theirs, in alarm");
        });

        let written = fs::read_to_string(dir.path().join("log_out")).unwrap();
        let said: Vec<&str> = written
            .lines()
            .filter_map(|line| line.split_once(": "))
            .map(|(_, said)| said)
            .collect();
        let expected = [
            "ours, in detail",
            "from another crate of ours, in detail",
            "theirs, in passing",
            "theirs, in alarm",
        ];
        assert_eq!(said, expected, "{written}");
    }

    #[test]
    fn a_file_that_is_switched_off_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log_out");
        let log = Arc::new(LogFile::new(10));
        log.open(path.clone()).unwrap();
        let logging = tracing_subscriber::registry().with(
            fmt::layer().with_ansi(false).with_writer(log.clone()).with_filter(switch(log.clone())),
        );

        // 写的那一步不再看开关：关着时还写进去的话，就是过滤没有拦下
        tracing::subscriber::with_default(logging, || {
            log.enabled.store(false, Ordering::Relaxed);
            tracing::info!("unseen");
            log.enabled.store(true, Ordering::Relaxed);
            tracing::info!("seen");
        });

        let written = fs::read_to_string(&path).unwrap();
        assert!(!written.contains("unseen") && written.contains("seen"), "{written}");
    }
}
