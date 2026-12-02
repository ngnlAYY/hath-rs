//! 写日志的线程：记日志的一边把格式化好的整条记录交给它，自己不等磁盘、不等控制台那头的管道。

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use super::LogFile;

/// 交给写日志的线程、还没写出去的记录最多这么多条；再多，记日志的一边就等着，不丢。
const BACKLOG: usize = 4096;

/// 要它把手上的记录写完时（退出、出了岔子、往控制台上直接打字之前），最多等这么久：写不出去
/// （比如控制台那头的管道堵住了）的时候，这些事不能跟着一直等。
const FLUSH_WAIT: Duration = Duration::from_secs(5);

/// 一条记录写到哪里。
#[derive(Debug, Clone, Copy)]
pub(super) enum Place {
    Console,
    /// log_out
    Out,
    /// log_err
    Err,
}

/// 写日志的线程手上的事。
enum Task {
    /// 把一条记录写到 Place。
    Write(Place, Vec<u8>),
    /// 前面交来的都写完了，回个话。
    Flush(SyncSender<()>),
}

/// 日志真正写进去的地方：控制台，和日志目录下的两个文件。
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
        // 日志本身写不出去，只剩 stderr 可说
        if let Err(error) = written {
            eprintln!("Could not write a log entry ({place:?}): {error}");
        }
    }
}

/// 把记录交给写日志的线程。线程起不来的话，就在记日志的线程上直接写。
pub(super) struct Scribe {
    pub(super) desk: Arc<Desk>,
    /// 交给写日志的线程的通道，和那个线程是谁。
    thread: Option<(SyncSender<Task>, ThreadId)>,
}

impl Scribe {
    pub(super) fn start(desk: Desk) -> Self {
        let desk = Arc::new(desk);
        let (queue, tasks) = mpsc::sync_channel(BACKLOG);
        let working = desk.clone();
        let spawned = thread::Builder::new()
            .name("hath-log".to_owned())
            .spawn(move || work(&working, &tasks));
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

    /// 交出一条记录，写到 place。
    pub(super) fn write(&self, place: Place, entry: &[u8]) {
        let handed = self
            .queue()
            .is_some_and(|queue| queue.send(Task::Write(place, entry.to_vec())).is_ok());
        // 没有写日志的线程可交（没起来、已经没了，或者记日志的就是它自己），就自己写
        if !handed {
            self.desk.write(place, entry);
        }
    }

    /// 交给写日志的线程的通道。记日志的就是那个线程自己时（比如它出了岔子）没有：交给自己的
    /// 记录，队列满着的时候会一直等下去。
    fn queue(&self) -> Option<&SyncSender<Task>> {
        let (queue, writer) = self.thread.as_ref()?;
        (thread::current().id() != *writer).then_some(queue)
    }

    /// 等已经交出去的记录都写出去，最多等 FLUSH_WAIT。
    pub(super) fn flush(&self) {
        let Some(queue) = self.queue() else {
            return;
        };
        let deadline = Instant::now() + FLUSH_WAIT;
        let (done, finished) = mpsc::sync_channel(1);
        let mut task = Task::Flush(done);
        // 队列满着的时候也不能一直等下去：send 没有时限，只好隔一会儿试一次
        let handed = loop {
            match queue.try_send(task) {
                Ok(()) => break true,
                Err(TrySendError::Full(again)) if Instant::now() < deadline => {
                    task = again;
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break false,
            }
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if !(handed && finished.recv_timeout(left).is_ok()) {
            eprintln!("Some log entries may not have been written out.");
        }
    }
}

/// 写日志的线程：交来一条写一条；要回话的，排在它前面的都写完了才轮到它。交东西的一边都没了
/// 才结束。
fn work(desk: &Desk, tasks: &Receiver<Task>) {
    for task in tasks {
        match task {
            Task::Write(place, entry) => desk.write(place, &entry),
            // 等着的那一边可能已经不等了（见 flush），回不了话也不要紧
            Task::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// 一层日志用的笔：这一层格式化好的每一条交给 Scribe，写到 place。
pub(super) struct Pen {
    pub(super) scribe: Arc<Scribe>,
    pub(super) place: Place,
}

/// 日志的每一条是一次写进来的。
impl Write for &Pen {
    fn write(&mut self, entry: &[u8]) -> io::Result<usize> {
        self.scribe.write(self.place, entry);
        Ok(entry.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
