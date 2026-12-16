//! 专门的后台写日志线程：调用方把日志交到队列里就走，不用等磁盘和标准输出。
//! 一条也不丢：磁盘或标准输出堵到队列（BACKLOG 条）排满时，再来写日志的要等空位。

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use super::LogFile;

const BACKLOG: usize = 4096;
const FLUSH_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub(super) enum Place {
    Console,
    Out,
    Err,
}

enum Task {
    Write(Place, Vec<u8>),
    Flush(SyncSender<()>),
}

pub(super) struct Desk {
    pub(super) out: Arc<LogFile>,
    pub(super) err: Arc<LogFile>,
}

impl Desk {
    fn write(&self, place: Place, entry: &[u8]) {
        let written = match place {
            Place::Console => io::stdout().lock().write_all(entry),
            Place::Out => self.out.append(entry),
            Place::Err => self.err.append(entry),
        };
        if let Err(error) = written {
            eprintln!("Could not write a log entry ({place:?}): {error}");
        }
    }
}

pub(super) struct Scribe {
    pub(super) desk: Arc<Desk>,
    /// 交给写线程的队列，满了要等空位；写线程没起来时为 None，日志直接写。
    thread: Option<(SyncSender<Task>, ThreadId)>,
}

impl Scribe {
    pub(super) fn start(desk: Desk) -> Self {
        let desk = Arc::new(desk);
        let (queue, tasks) = mpsc::sync_channel(BACKLOG);
        let working = desk.clone();
        let spawned =
            thread::Builder::new().name("hath-log".to_owned()).spawn(move || work(&working, tasks));
        let thread = match spawned {
            Ok(handle) => Some((queue, handle.thread().id())),
            Err(error) => {
                eprintln!(
                    "Could not start the thread that writes the logs, so they are written directly: {error}"
                );
                None
            }
        };
        Self { desk, thread }
    }

    pub(super) fn write(&self, place: Place, entry: &[u8]) {
        let handed = self
            .queue()
            .is_some_and(|queue| queue.send(Task::Write(place, entry.to_vec())).is_ok());
        if !handed {
            self.desk.write(place, entry);
        }
    }

    /// 写线程自己写日志时不经队列，免得等自己。
    fn queue(&self) -> Option<&SyncSender<Task>> {
        let (queue, writer) = self.thread.as_ref()?;
        (thread::current().id() != *writer).then_some(queue)
    }

    pub(super) fn flush(&self) {
        self.flush_within(FLUSH_WAIT);
    }

    fn flush_within(&self, wait: Duration) {
        let Some(queue) = self.queue() else {
            return;
        };
        let deadline = Instant::now() + wait;
        let (done, finished) = mpsc::sync_channel(1);
        let mut task = Task::Flush(done);
        // 队列满了就隔一毫秒再试，到期限还排不上就算了
        while let Err(TrySendError::Full(back)) = queue.try_send(task)
            && Instant::now() < deadline
        {
            task = back;
            thread::sleep(Duration::from_millis(1));
        }
        if finished.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_err() {
            eprintln!("Some log entries may not have been written out.");
        }
    }
}

fn work(desk: &Desk, tasks: Receiver<Task>) {
    for task in tasks {
        match task {
            Task::Write(place, entry) => desk.write(place, &entry),
            Task::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

pub(super) struct Pen {
    pub(super) scribe: Arc<Scribe>,
    pub(super) place: Place,
}

impl Write for &Pen {
    fn write(&mut self, entry: &[u8]) -> io::Result<usize> {
        self.scribe.write(self.place, entry);
        Ok(entry.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};

    use super::super::Open;
    use super::*;

    fn desk_in(dir: &std::path::Path) -> Desk {
        let (out, err) = (Arc::new(LogFile::new(100)), Arc::new(LogFile::new(10)));
        out.open(dir.join("log_out")).unwrap();
        err.open(dir.join("log_err")).unwrap();
        Desk { out, err }
    }

    #[test]
    fn writes_wait_for_room_and_flush_gives_up_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let scribe = Scribe::start(desk_in(dir.path()));
        // 写线程取走第一条后卡在日志文件的锁上，队列随后被填满
        let held = scribe.desk.out.open.lock();
        for _ in 0..=BACKLOG {
            scribe.write(Place::Out, b"x\n");
        }
        thread::scope(|scope| {
            // 这时再来的写入要等空位，而不是丢掉；flush 等到期限就不等了
            let late = scope.spawn(|| scribe.write(Place::Out, b"late\n"));
            scribe.flush_within(Duration::from_millis(5));
            drop(held);
            late.join().unwrap();
        });
        scribe.flush();
        let written = fs::read_to_string(dir.path().join("log_out")).unwrap();
        assert!(written.ends_with("x\nlate\n"), "{written:?}");
    }

    #[test]
    fn without_a_writer_thread_entries_go_straight_to_their_place() {
        let dir = tempfile::tempdir().unwrap();
        let scribe = Arc::new(Scribe { desk: Arc::new(desk_in(dir.path())), thread: None });
        scribe.write(Place::Console, b"");
        scribe.write(Place::Out, b"to out\n");
        scribe.write(Place::Err, b"to err\n");
        scribe.flush();
        assert_eq!(fs::read_to_string(dir.path().join("log_out")).unwrap(), "to out\n");
        assert_eq!(fs::read_to_string(dir.path().join("log_err")).unwrap(), "to err\n");
        // 写不进去的文件只报一句，调用方照常往下走
        let path = dir.path().join("log_out");
        let file = File::open(&path).unwrap();
        *scribe.desk.out.open.lock() = Some(Open { path, file, written: 0 });
        let mut pen = &Pen { scribe, place: Place::Out };
        pen.write_all(b"lost\n").unwrap();
        pen.flush().unwrap();
    }
}
