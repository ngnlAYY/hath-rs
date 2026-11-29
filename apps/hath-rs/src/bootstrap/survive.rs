//! 主流程里的一段工作半路出了岔子（panic）时，不让它把整个程序带走：程序还得向服务器
//! 道别、把手上的事收尾。

use std::future::poll_fn;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

/// 跑 work，返回它的结果；它半路 panic 了的话接住，返回 None。panic 出在哪里、说了什么，
/// 日志那边已经记下了。
///
/// 接住之后 work 不会再被碰。可是它经手过的、别处也看得到的东西也许只改了一半：调用的人
/// 接下来只该收尾，不该照常干下去。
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

    async fn breaking_off() -> u8 {
        tokio::task::yield_now().await;
        panic!("the work broke off")
    }

    #[tokio::test]
    async fn work_that_finishes_gives_its_result() {
        assert_eq!(surviving(finishing()).await, Some(7));
    }

    #[tokio::test]
    async fn work_that_panics_halfway_is_caught_and_the_caller_goes_on() {
        assert_eq!(surviving(breaking_off()).await, None);
        // 接住一回之后，别的工作照样跑得了
        assert_eq!(surviving(finishing()).await, Some(7));
    }
}
