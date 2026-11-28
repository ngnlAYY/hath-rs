//! servercmd 的 threaded_proxy_test：同时向另一个客户端取若干份测速数据，报告成功的份数和用时。

use std::sync::Arc;
use std::time::{Duration, Instant};

use hath_fetch::{FetchError, Fetcher, Limits};
use hath_protocol::request::ProxyTest;
use tracing::debug;

/// 每一份数据最多试这么多次，与官方客户端一致。
const ATTEMPTS: u32 = 3;

/// 每一次尝试的时限：总共一分钟，其间对方最多可以沉默 10 秒，与官方客户端一致。
const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(60) };

/// 做完整个测试，得到给服务器的答复。
pub(crate) async fn run(fetcher: &Arc<Fetcher>, test: &ProxyTest) -> String {
    debug!(
        "Running speedtest against hostname={} protocol={} port={} testsize={} testcount={}",
        test.hostname, test.protocol, test.port, test.size, test.count
    );
    let downloads: Vec<_> = (0..test.count)
        .map(|_| {
            // 末尾的随机数只是为了让每个地址都不一样
            let url = format!(
                "{}://{}:{}/t/{}/{}/{}/{}",
                test.protocol,
                test.hostname,
                test.port,
                test.size,
                test.time,
                test.key,
                fastrand::i32(0..i32::MAX)
            );
            let fetcher = fetcher.clone();
            tokio::spawn(async move { download(&fetcher, &url).await })
        })
        .collect();

    let mut successes = 0u32;
    let mut total = Duration::ZERO;
    for download in downloads {
        // 对方给的数据比要求的少，不算数
        if let Ok(Some((length, elapsed))) = download.await
            && length >= u64::from(test.size)
        {
            successes += 1;
            total += elapsed;
        }
    }
    format!("OK:{successes}-{}", total.as_millis())
}

/// 取一份数据并丢弃，得到它的长度，以及从第一块数据到来到收完用了多久；没有取成时是 None。
async fn download(fetcher: &Fetcher, url: &str) -> Option<(u64, Duration)> {
    for attempt in 1..=ATTEMPTS {
        match attempt_download(fetcher, url).await {
            Ok(measured) => return Some(measured),
            Err(error) => {
                debug!("Speedtest download failed (attempt {attempt} of {ATTEMPTS}): {error}");
                // 与官方客户端一样，对方说没有这个地址就不再试
                if error.status() == Some(404) {
                    break;
                }
            }
        }
    }
    None
}

async fn attempt_download(fetcher: &Fetcher, url: &str) -> Result<(u64, Duration), FetchError> {
    // 测的是到对方的直连速度，不走图片代理
    let mut incoming = fetcher.get(url, &[], LIMITS, false).await?;
    let mut first_chunk_at = None;
    while incoming.chunk().await?.is_some() {
        first_chunk_at.get_or_insert_with(Instant::now);
    }
    let elapsed = first_chunk_at.map_or(Duration::ZERO, |at| at.elapsed());
    Ok((incoming.length(), elapsed))
}
