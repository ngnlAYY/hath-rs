//! Catch panics in async tasks so the client can still notify the server and shut down cleanly.

use std::future::poll_fn;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

const PANICKED: &str = "An internal error (a panic) stopped the client; the log says where.";

/// 跑完 `work`；它 panic 了就是 `Err(PANICKED)`，不连累别的任务。
pub(super) async fn surviving<T>(work: impl Future<Output = T>) -> Result<T, &'static str> {
    let mut work = pin!(work);
    poll_fn(|context| match panic::catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(context))) {
        Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(_) => Poll::Ready(Err(PANICKED)),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_ends_only_the_work_that_panicked() {
        // 同一种 future：一回跑完，一回 panic
        let work = |boom: bool| async move {
            tokio::task::yield_now().await;
            assert!(!boom);
        };
        assert_eq!(surviving(work(false)).await, Ok(()));
        assert_eq!(surviving(work(true)).await, Err(PANICKED));
        assert_eq!(surviving(work(false)).await, Ok(()));
    }
}
