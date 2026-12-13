//! 专门的后台写日志线程，调用方不会被慢磁盘或堵住的标准输出拖住。

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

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

#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    space: Condvar,
    items: Condvar,
}

#[derive(Default)]
struct QueueState {
    items: VecDeque<Task>,
    closed: bool,
}

impl Queue {
    /// 排到队尾；队列满了就等空位，有 deadline 时等不到就返回 false。队列只在 Scribe 释放时才关，
    /// 而那时不会再有人来排，所以排队时不必看 closed。
    fn push(&self, task: Task, deadline: Option<Instant>) -> bool {
        let mut state = self.state.lock();
        while state.items.len() >= BACKLOG {
            match deadline {
                None => self.space.wait(&mut state),
                Some(deadline) => {
                    if self.space.wait_until(&mut state, deadline).timed_out() {
                        return false;
                    }
                }
            }
        }
        state.items.push_back(task);
        self.items.notify_one();
        true
    }

    fn pop(&self) -> Option<Task> {
        let mut state = self.state.lock();
        while state.items.is_empty() && !state.closed {
            self.items.wait(&mut state);
        }
        let task = state.items.pop_front()?;
        self.space.notify_one();
        Some(task)
    }
}

pub(super) struct Scribe {
    pub(super) desk: Arc<Desk>,
    thread: Option<(Arc<Queue>, ThreadId)>,
}

impl Scribe {
    pub(super) fn start(desk: Desk) -> Self {
        let desk = Arc::new(desk);
        let queue = Arc::new(Queue::default());
        let working = (desk.clone(), queue.clone());
        let spawned = thread::Builder::new()
            .name("hath-log".to_owned())
            .spawn(move || work(&working.0, &working.1));
        match spawned {
            Ok(handle) => Self { desk, thread: Some((queue, handle.thread().id())) },
            Err(error) => {
                eprintln!(
                    "Could not start the thread that writes the logs, so they are written directly: {error}"
                );
                Self { desk, thread: None }
            }
        }
    }

    pub(super) fn write(&self, place: Place, entry: &[u8]) {
        let handed =
            self.queue().is_some_and(|queue| queue.push(Task::Write(place, entry.to_vec()), None));
        if !handed {
            self.desk.write(place, entry);
        }
    }

    fn queue(&self) -> Option<&Queue> {
        let (queue, writer) = self.thread.as_ref()?;
        (thread::current().id() != *writer).then_some(queue.as_ref())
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
        let handed = queue.push(Task::Flush(done), Some(deadline));
        let left = deadline.saturating_duration_since(Instant::now());
        if !(handed && finished.recv_timeout(left).is_ok()) {
            eprintln!("Some log entries may not have been written out.");
        }
    }
}

impl Drop for Scribe {
    fn drop(&mut self) {
        if let Some((queue, _)) = &self.thread {
            let mut state = queue.state.lock();
            state.closed = true;
            queue.items.notify_all();
            queue.space.notify_all();
        }
    }
}

fn work(desk: &Desk, queue: &Queue) {
    while let Some(task) = queue.pop() {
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
    fn flush_times_out_when_writer_is_blocked_with_full_backlog() {
        let dir = tempfile::tempdir().unwrap();
        let scribe = Scribe::start(desk_in(dir.path()));

        let held = scribe.desk.out.open.lock();
        scribe.write(Place::Out, b"first\n");
        let queue = &scribe.thread.as_ref().unwrap().0;
        while !queue.state.lock().items.is_empty() {
            thread::yield_now();
        }
        // 写线程卡在 `open.lock()` 上，把积压队列填满。
        for _ in 0..BACKLOG {
            scribe.write(Place::Out, b"x\n");
        }
        thread::scope(|scope| {
            // 这时再来的写入要等空位，而不是丢掉。
            let late = scope.spawn(|| scribe.write(Place::Out, b"late\n"));
            scribe.flush_within(Duration::from_millis(5));
            drop(held);
            late.join().unwrap();
        });
        scribe.flush();
        let written = fs::read_to_string(dir.path().join("log_out")).unwrap();
        assert!(written.ends_with("late\n"), "{written:?}");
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

        // 写不进去的文件只报一句，调用方照常往下走。
        let path = dir.path().join("log_out");
        let file = File::open(&path).unwrap();
        *scribe.desk.out.open.lock() = Some(Open { path, file, written: 0 });
        let mut pen = &Pen { scribe, place: Place::Out };
        pen.write_all(b"lost\n").unwrap();
        pen.flush().unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("log_out")).unwrap(), "to out\n");
    }
}
