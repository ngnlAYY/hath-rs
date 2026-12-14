//! 控制台和滚动的文件日志（log_out 与 log_err），由专门的写线程负责落地。

mod scribe;

use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use tracing::level_filters::LevelFilter;
use tracing::{error, warn};
use tracing_subscriber::filter::{FilterExt, Targets, filter_fn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry, fmt, reload};

use self::scribe::{Desk, Pen, Place, Scribe};

const OUT_LIMIT: u32 = 100_000;
const ERR_LIMIT: u32 = 10_000;
const OWN: &str = "hath_";

struct LogFile {
    limit: u32,
    enabled: AtomicBool,
    open: Mutex<Option<Open>>,
}

struct Open {
    path: PathBuf,
    file: File,
    written: u32,
}

impl LogFile {
    fn new(limit: u32) -> Self {
        Self { limit, enabled: AtomicBool::new(true), open: Mutex::new(None) }
    }

    fn open(&self, path: PathBuf) -> io::Result<()> {
        let file = start(&path)?;
        *self.open.lock() = Some(Open { path, file, written: 0 });
        Ok(())
    }

    fn append(&self, entry: &[u8]) -> io::Result<()> {
        let mut open = self.open.lock();
        let Some(open) = open.as_mut() else {
            return Ok(());
        };
        if open.written >= self.limit {
            open.file = start(&open.path)?;
            open.written = 0;
        }
        open.file.write_all(entry)?;
        open.written += 1;
        Ok(())
    }
}

/// 把原有的日志改名成 .old，再开一个新的。
fn start(path: &Path) -> io::Result<File> {
    if let Err(error) = fs::rename(path, path.with_added_extension("old"))
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    File::create(path)
}

pub(crate) struct Logs {
    scribe: Arc<Scribe>,
    console: reload::Handle<LevelFilter, Registry>,
}

static SCRIBE: OnceLock<Arc<Scribe>> = OnceLock::new();

pub(crate) fn init() -> Logs {
    let scribe = SCRIBE.get_or_init(start_scribe).clone();
    let pen = |place| Arc::new(Pen { scribe: scribe.clone(), place });
    let (shown, console) = reload::Layer::new(LevelFilter::INFO);
    let ansi = io::stdout().is_terminal();
    let recorded =
        Targets::new().with_default(LevelFilter::INFO).with_target(OWN, LevelFilter::DEBUG);
    let out = scribe.desk.out.clone();
    let switch = filter_fn(move |_| out.enabled.load(Ordering::Relaxed));
    tracing_subscriber::registry()
        .with(fmt::layer().with_ansi(ansi).with_writer(pen(Place::Console)).with_filter(shown))
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(pen(Place::Out))
                .with_filter(recorded.and(switch)),
        )
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(pen(Place::Err))
                .with_filter(LevelFilter::WARN),
        )
        .init();
    let print = panic::take_hook();
    let recording = scribe.clone();
    panic::set_hook(Box::new(move |panic| {
        let unknown = "an unknown place".to_owned();
        let place = panic.location().map_or(unknown, ToString::to_string);
        let said = panic.payload_as_str().unwrap_or("nothing");
        error!("Internal error (a panic) at {place}: {said}");
        recording.flush();
        print(panic);
    }));
    Logs { scribe, console }
}

fn start_scribe() -> Arc<Scribe> {
    let out = Arc::new(LogFile::new(OUT_LIMIT));
    let err = Arc::new(LogFile::new(ERR_LIMIT));
    Arc::new(Scribe::start(Desk { out, err }))
}

#[cfg(test)]
pub(crate) fn test_logs() -> Logs {
    let (_, console) = reload::Layer::new(LevelFilter::INFO);
    Logs { scribe: start_scribe(), console }
}

pub(crate) fn flush() {
    if let Some(scribe) = SCRIBE.get() {
        scribe.flush();
    }
}

impl Logs {
    pub(crate) fn open(&self, dir: &Path) -> io::Result<()> {
        self.scribe.desk.err.open(dir.join("log_err"))?;
        self.scribe.desk.out.open(dir.join("log_out"))
    }

    pub(crate) fn quiet(&self, quiet: u8) {
        let levels = [LevelFilter::INFO, LevelFilter::WARN, LevelFilter::ERROR];
        let shown = levels.get(usize::from(quiet)).copied().unwrap_or(LevelFilter::OFF);
        if let Err(error) = self.console.reload(shown) {
            warn!("Could not change what the console shows: {error}");
        }
    }

    pub(crate) fn write_out(&self, enabled: bool) {
        self.scribe.desk.out.enabled.store(enabled, Ordering::Relaxed);
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        self.scribe.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_files_rotate_on_open_and_at_their_limit() {
        let log = LogFile::new(2);
        log.append(b"before opening\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (path, old) = (dir.path().join("log_out"), dir.path().join("log_out.old"));
        fs::write(&path, "last run\n").unwrap();
        log.open(path.clone()).unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "last run\n");
        for entry in ["1\n", "2\n", "3\n"] {
            log.append(entry.as_bytes()).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "3\n");
        assert_eq!(fs::read_to_string(&old).unwrap(), "1\n2\n");

        // 改不了名、开不了新文件时报错
        assert!(log.open(path.join("log_out")).is_err());
        assert!(test_logs().open(&path).is_err());
        log.append(b"4\n").unwrap();
        drop(dir);
        assert!(log.append(b"5\n").is_err());
        // 控制台的过滤层已经没了：改级别只记一条警告；没装上日志时 flush 什么也不做
        test_logs().quiet(1);
        flush();
    }

    /// init 装的是进程级的订阅者和 panic 钩子，所以让测试程序自己再跑一份来试。
    #[test]
    fn init_logs_to_console_and_files_and_records_panics() {
        const CHILD_DIR: &str = "HATH_TEST_LOGGING_DIR";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let logs = init();
            logs.open(Path::new(&dir)).unwrap();
            tracing::info!("seen everywhere");
            tracing::debug!("seen in the file only");
            tracing::info!(target: "quinn_proto", "theirs, in passing");
            tracing::debug!(target: "quinn_proto", "theirs, in detail");
            logs.quiet(3);
            tracing::warn!("seen in the files only");
            logs.write_out(false);
            tracing::warn!("seen in the error file only");
            assert!(panic::catch_unwind(|| panic!("the roof fell in")).is_err());
            flush();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let name = "logging::tests::init_logs_to_console_and_files_and_records_panics";
        let _starting = crate::rpc::mock::STARTING.blocking_lock();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD_DIR, dir.path())
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let console = String::from_utf8_lossy(&child.stdout);
        let [out, err] =
            ["log_out", "log_err"].map(|f| fs::read_to_string(dir.path().join(f)).unwrap());
        assert!(console.contains("seen everywhere") && !console.contains("only"), "{console}");
        for said in ["seen everywhere", "in the file only", "in the files only", "in passing"] {
            assert!(out.contains(said), "{said} missing from {out}");
        }
        assert!(!out.contains("error file") && !out.contains("in detail") && !out.contains("roof"));
        for said in [
            "seen in the files only",
            "seen in the error file only",
            "ERROR hath_rs::logging: Internal error (a panic) at",
            "the roof fell in",
        ] {
            assert!(err.contains(said), "{said} missing from {err}");
        }
        assert!(!err.contains("seen everywhere"), "{err}");
    }
}
