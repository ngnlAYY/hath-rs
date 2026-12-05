//! Console and rotating file logging (log_out and log_err) backed by a dedicated writer thread.

mod scribe;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use tracing::level_filters::LevelFilter;
use tracing::{Metadata, error, warn};
use tracing_subscriber::filter::{FilterExt, FilterFn, Targets, filter_fn};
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

fn start(path: &Path) -> io::Result<File> {
    let mut old = OsString::from(path);
    old.push(".old");
    match fs::rename(path, old) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    File::create(path)
}

pub(crate) struct Logs {
    scribe: Arc<Scribe>,
    console: reload::Handle<LevelFilter, Registry>,
}

static SCRIBE: OnceLock<Arc<Scribe>> = OnceLock::new();

pub(crate) fn init() -> Logs {
    let scribe = SCRIBE
        .get_or_init(|| {
            let out = Arc::new(LogFile::new(OUT_LIMIT));
            let err = Arc::new(LogFile::new(ERR_LIMIT));
            Arc::new(Scribe::start(Desk { out, err }))
        })
        .clone();
    let pen = |place| Arc::new(Pen { scribe: scribe.clone(), place });
    let (shown, console) = reload::Layer::new(LevelFilter::INFO);
    let ansi = io::stdout().is_terminal();
    tracing_subscriber::registry()
        .with(fmt::layer().with_ansi(ansi).with_writer(pen(Place::Console)).with_filter(shown))
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(pen(Place::Out))
                .with_filter(recorded().and(switch(scribe.desk.out.clone()))),
        )
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(pen(Place::Err))
                .with_filter(LevelFilter::WARN),
        )
        .init();
    record_panics(scribe.clone());
    Logs { scribe, console }
}

#[cfg(test)]
pub(crate) fn test_logs() -> Logs {
    let out = Arc::new(LogFile::new(OUT_LIMIT));
    let err = Arc::new(LogFile::new(ERR_LIMIT));
    let scribe = Arc::new(Scribe::start(Desk { out, err }));
    let (_, console) = reload::Layer::new(LevelFilter::INFO);
    Logs { scribe, console }
}

pub(crate) fn flush() {
    if let Some(scribe) = SCRIBE.get() {
        scribe.flush();
    }
}

fn recorded() -> Targets {
    Targets::new().with_default(LevelFilter::INFO).with_target(OWN, LevelFilter::DEBUG)
}

fn switch(log: Arc<LogFile>) -> FilterFn<impl Fn(&Metadata<'_>) -> bool> {
    filter_fn(move |_| log.enabled.load(Ordering::Relaxed))
}

fn record_panics(scribe: Arc<Scribe>) {
    let print = panic::take_hook();
    panic::set_hook(Box::new(move |panic| {
        let place =
            panic.location().map_or_else(|| "an unknown place".to_owned(), ToString::to_string);
        let said = panic.payload_as_str().unwrap_or("nothing");
        error!("Internal error (a panic) at {place}: {said}");
        scribe.flush();
        print(panic);
    }));
}

impl Logs {
    pub(crate) fn open(&self, dir: &Path) -> io::Result<()> {
        self.scribe.desk.err.open(dir.join("log_err"))?;
        self.scribe.desk.out.open(dir.join("log_out"))
    }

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
    use std::time::Duration;

    use super::*;

    fn write(log: &LogFile, entries: &[&str]) {
        for entry in entries {
            log.append(entry.as_bytes()).unwrap();
        }
    }

    fn writing_to(path: PathBuf) -> (Arc<Scribe>, Arc<Pen>) {
        let out = Arc::new(LogFile::new(100));
        out.open(path).unwrap();
        let err = Arc::new(LogFile::new(10));
        let scribe = Arc::new(Scribe::start(Desk { out, err }));
        let pen = Arc::new(Pen { scribe: scribe.clone(), place: Place::Out });
        (scribe, pen)
    }

    #[test]
    fn log_file_rotates_on_open_and_limit() {
        let log = LogFile::new(2);
        write(&log, &["early\n"]);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log_out");
        fs::write(&path, "last run\n").unwrap();
        log.open(path.clone()).unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("log_out.old")).unwrap(), "last run\n");

        write(&log, &["1\n", "2\n", "3\n"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "3\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_out.old")).unwrap(), "1\n2\n");
        write(&log, &["4\n", "5\n"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "5\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_out.old")).unwrap(), "3\n4\n");
    }

    #[test]
    fn nonblocking_logging_filters_and_panic_hook() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log_out");
        let (scribe, pen) = writing_to(path.clone());
        let logging =
            tracing_subscriber::registry().with(fmt::layer().with_ansi(false).with_writer(pen));
        let (done, finished) = std::sync::mpsc::channel();

        let held = scribe.desk.out.open.lock();
        std::thread::spawn(move || {
            tracing::subscriber::with_default(logging, || {
                for serial in 0..20 {
                    tracing::info!("entry {serial}");
                }
            });
            done.send(()).unwrap();
        });
        let returned = finished.recv_timeout(Duration::from_secs(5));
        drop(held);
        assert!(returned.is_ok(), "logging waited for the file");

        scribe.flush();
        let written = fs::read_to_string(&path).unwrap();
        let said: Vec<&str> =
            written.lines().filter_map(|l| l.split_once(": ")).map(|(_, s)| s).collect();
        let expected: Vec<String> = (0..20).map(|s| format!("entry {s}")).collect();
        assert_eq!(said, expected);

        // Panic hook writes directly.
        let err_path = dir.path().join("log_err");
        let (err_scribe, err_pen) = writing_to(err_path.clone());
        let err_sub =
            tracing_subscriber::registry().with(fmt::layer().with_ansi(false).with_writer(err_pen));
        record_panics(err_scribe);
        tracing::subscriber::with_default(err_sub, || {
            assert!(panic::catch_unwind(|| panic!("the roof fell in")).is_err());
        });
        let written = fs::read_to_string(&err_path).unwrap();
        assert!(written.contains("ERROR") && written.contains("the roof fell in"));

        // Target filter & switch filter.
        let f_path = dir.path().join("filtered");
        let (f_scribe, f_pen) = writing_to(f_path.clone());
        let out = f_scribe.desk.out.clone();
        let sub = tracing_subscriber::registry().with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(f_pen)
                .with_filter(recorded().and(switch(out.clone()))),
        );
        tracing::subscriber::with_default(sub, || {
            out.enabled.store(false, Ordering::Relaxed);
            tracing::info!("unseen");
            out.enabled.store(true, Ordering::Relaxed);
            tracing::debug!("ours, in detail");
            tracing::debug!(target: "hath_protocol::sign", "ours2");
            tracing::debug!(target: "quinn_proto::connection", "theirs, in detail");
            tracing::info!(target: "quinn_proto::connection", "theirs, in passing");
            tracing::warn!(target: "rustls::conn", "theirs, in alarm");
        });
        f_scribe.flush();
        let written = fs::read_to_string(&f_path).unwrap();
        let said: Vec<&str> =
            written.lines().filter_map(|l| l.split_once(": ")).map(|(_, s)| s).collect();
        assert_eq!(said, ["ours, in detail", "ours2", "theirs, in passing", "theirs, in alarm"]);

        let logs = test_logs();
        logs.open(dir.path()).unwrap();
        logs.write_out(false);
        for level in 0..=3 {
            logs.quiet(level);
        }
        flush();
    }
}
