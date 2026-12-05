//! servercmd 的 threaded_proxy_test：并发拉取测速数据并统计成功次数与耗时。

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fetch::{FetchError, Fetcher, Limits};
use hath_protocol::request::ProxyTest;
use tracing::debug;

const ATTEMPTS: u32 = 3;
const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(60) };

pub(crate) async fn run(fetcher: &Arc<Fetcher>, test: &ProxyTest) -> String {
    debug!(
        "Running speedtest against hostname={} protocol={} port={} testsize={} testcount={}",
        test.hostname, test.protocol, test.port, test.size, test.count
    );
    let downloads: Vec<_> = (0..test.count)
        .map(|_| {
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
        if let Ok(Some((length, elapsed))) = download.await
            && length >= u64::from(test.size)
        {
            successes += 1;
            total += elapsed;
        }
    }
    format!("OK:{successes}-{}", total.as_millis())
}

async fn download(fetcher: &Fetcher, url: &str) -> Option<(u64, Duration)> {
    for attempt in 1..=ATTEMPTS {
        match attempt_download(fetcher, url).await {
            Ok(measured) => return Some(measured),
            Err(error) => {
                debug!("Speedtest download failed (attempt {attempt} of {ATTEMPTS}): {error}");
                if error.status() == Some(404) {
                    break;
                }
            }
        }
    }
    None
}

async fn attempt_download(fetcher: &Fetcher, url: &str) -> Result<(u64, Duration), FetchError> {
    let mut incoming = fetcher.get(url, &[], LIMITS, false).await?;
    let mut first_chunk_at = None;
    while incoming.chunk().await?.is_some() {
        first_chunk_at.get_or_insert_with(Instant::now);
    }
    let elapsed = first_chunk_at.map_or(Duration::ZERO, |at| at.elapsed());
    Ok((incoming.length(), elapsed))
}
