//! servercmd 的 threaded_proxy_test：并发拉取测速数据并统计成功次数与耗时。

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fetch::{FetchError, Fetcher, Limits};
use hath_protocol::request::ProxyTest;
use tracing::{debug, warn};

const ATTEMPTS: u32 = 3;
/// 一回测速最多同时取这么多份：服务器要得再多也只取这些，免得一条指令就把连接和内存占光。
const MAX_DOWNLOADS: u32 = 1024;
const LIMITS: Limits = Limits { stall: Duration::from_secs(10), total: Duration::from_secs(60) };

pub(crate) async fn run(fetcher: &Arc<Fetcher>, test: &ProxyTest) -> String {
    debug!(
        "Running speedtest against hostname={} protocol={} port={} testsize={} testcount={}",
        test.hostname, test.protocol, test.port, test.size, test.count
    );
    let base = format!(
        "{}://{}:{}/t/{}/{}/{}",
        test.protocol, test.hostname, test.port, test.size, test.time, test.key
    );
    if test.count > MAX_DOWNLOADS {
        warn!(
            "The server asked for {} speedtest downloads at once; running {MAX_DOWNLOADS}.",
            test.count
        );
    }
    let downloads: Vec<_> = (0..test.count.min(MAX_DOWNLOADS))
        .map(|_| {
            let url = format!("{base}/{}", fastrand::i32(0..i32::MAX));
            tokio::spawn(download(fetcher.clone(), url))
        })
        .collect();
    let (mut successes, mut total) = (0u32, Duration::ZERO);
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

/// 取一份测速数据，最多试 ATTEMPTS 次，对方说 404 就不再试：给出声明的长度和从收到第一块起的耗时。
async fn download(fetcher: Arc<Fetcher>, url: String) -> Option<(u64, Duration)> {
    let (mut attempt, mut retry) = (0, true);
    while retry && attempt < ATTEMPTS {
        attempt += 1;
        let measured = async {
            let mut incoming = fetcher.get(&url, &[], LIMITS, false).await?;
            let mut first_chunk_at = None;
            while incoming.chunk().await?.is_some() {
                first_chunk_at.get_or_insert_with(Instant::now);
            }
            let elapsed = first_chunk_at.map_or(Duration::ZERO, |at| at.elapsed());
            Ok::<_, FetchError>((incoming.length(), elapsed))
        };
        match measured.await {
            Ok(measured) => return Some(measured),
            Err(error) => {
                debug!("Speedtest download failed (attempt {attempt} of {ATTEMPTS}): {error}");
                retry = error.status() != Some(404);
            }
        }
    }
    None
}
