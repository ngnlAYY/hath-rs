//! Catch panics in async tasks so the client can still notify the server and shut down cleanly.

use std::future::poll_fn;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

pub(super) async fn surviving<T>(work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    poll_fn(|context| match panic::catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(context))) {
        Ok(Poll::Ready(output)) => Poll::Ready(Some(output)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(_) => Poll::Ready(None),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn finishing() -> u8 {
        tokio::task::yield_now().await;
        7
    }

    #[tokio::test]
    async fn catches_panic_without_stopping_caller() {
        assert_eq!(surviving(finishing()).await, Some(7));
        assert_eq!(
            surviving(async {
                tokio::task::yield_now().await;
                panic!("boom")
            })
            .await,
            None
        );
        assert_eq!(surviving(finishing()).await, Some(7));
    }
}
