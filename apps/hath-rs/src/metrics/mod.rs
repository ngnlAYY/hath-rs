//! OpenMetrics 指标采集，命名、单位和分桶与 hath-rust 保持兼容。

use std::fmt;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use prometheus_client::collector::Collector;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::{Metric, Registry, Unit};

type Labels = [(&'static str, &'static str); 1];
type Reading = Gauge<u64, AtomicU64>;

const HTTP_1_1: Labels = [("version", "HTTP/1.1")];

const SENT_SECONDS: [f64; 13] =
    [0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0, 30.0];
const RECEIVED_SECONDS: [f64; 9] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
const GALLERY_FILE_SECONDS: [f64; 9] = [0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

/// 导出时才采样的瞬时状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Readings {
    pub(crate) connections: u64,
    pub(crate) static_ranges: u64,
    pub(crate) cache_capacity: u64,
    pub(crate) cache_count: u64,
    pub(crate) cache_size: u64,
}

/// 指标注册表与预解析的计数器/直方图句柄，热路径无锁更新。
pub(crate) struct Metrics {
    registry: Registry,
    requests: Counter,
    sent_bytes: Counter,
    sent_seconds: Histogram,
    received: Counter,
    received_bytes: Counter,
    fetch_url_seconds: Histogram,
    download_seconds: Histogram,
    connections: Reading,
    static_ranges: Reading,
    cache_capacity: Reading,
    cache_count: Reading,
    cache_size: Reading,
    galleries: Counter,
    gallery_files: Counter,
    gallery_bytes: Counter,
    gallery_file_seconds: Histogram,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub(crate) fn new() -> Self {
        let sent_bytes = Family::<Labels, Counter>::default();
        let sent_seconds =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(SENT_SECONDS));
        let received_seconds =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(RECEIVED_SECONDS));
        let mut m = Self {
            registry: Registry::with_prefix("hath"),
            requests: Counter::default(),
            sent_bytes: sent_bytes.get_or_create_owned(&HTTP_1_1),
            sent_seconds: sent_seconds.get_or_create_owned(&HTTP_1_1),
            received: Counter::default(),
            received_bytes: Counter::default(),
            fetch_url_seconds: received_seconds.get_or_create_owned(&[("phase", "FetchUrl")]),
            download_seconds: received_seconds.get_or_create_owned(&[("phase", "Download")]),
            connections: Reading::default(),
            static_ranges: Reading::default(),
            cache_capacity: Reading::default(),
            cache_count: Reading::default(),
            cache_size: Reading::default(),
            galleries: Counter::default(),
            gallery_files: Counter::default(),
            gallery_bytes: Counter::default(),
            gallery_file_seconds: Histogram::new(GALLERY_FILE_SECONDS),
        };
        let r = &mut m.registry;
        r.register("cache_sent", "Number of files sent", m.requests.clone());
        bytes(r, "cache_sent_size", "Number of bytes sent", sent_bytes);
        seconds(r, "cache_sent_duration", "Histogram of cache sent", sent_seconds);
        r.register("cache_received", "Number of files received", m.received.clone());
        bytes(r, "cache_received_size", "Number of bytes received", m.received_bytes.clone());
        seconds(r, "cache_received_duration", "Histogram of cache received", received_seconds);
        r.register("connections", "Number of connections", m.connections.clone());
        r.register("cache_count", "Number of files in cache", m.cache_count.clone());
        bytes(r, "cache_size", "Number of bytes in cache", m.cache_size.clone());
        bytes(r, "cache_capacity", "Cache capacity", m.cache_capacity.clone());
        r.register("static_range", "Static range", m.static_ranges.clone());
        r.register("download_count", "Number of tasks received by downloader", m.galleries.clone());
        r.register("download_file_count", "Number of files downloaded", m.gallery_files.clone());
        bytes(r, "download_size", "Number of bytes downloaded", m.gallery_bytes.clone());
        seconds(r, "download_duration", "Histogram of download", m.gallery_file_seconds.clone());
        r.register_collector(Box::new(Uptime { since: Instant::now() }));
        m
    }

    pub(crate) fn request_started(&self) {
        self.requests.inc();
    }

    pub(crate) fn response_finished(&self, bytes: u64, took: Duration) {
        self.sent_bytes.inc_by(bytes);
        self.sent_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn sources_fetched(&self, took: Duration) {
        self.fetch_url_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn upstream_bytes(&self, bytes: u64) {
        self.received_bytes.inc_by(bytes);
    }

    pub(crate) fn file_received(&self, took: Duration) {
        self.received.inc();
        self.download_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn gallery_started(&self) {
        self.galleries.inc();
    }

    pub(crate) fn gallery_bytes(&self, bytes: u64) {
        self.gallery_bytes.inc_by(bytes);
    }

    pub(crate) fn gallery_file_downloaded(&self, took: Duration) {
        self.gallery_files.inc();
        self.gallery_file_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn encode(&self, readings: &Readings) -> Result<String, fmt::Error> {
        self.connections.set(readings.connections);
        self.static_ranges.set(readings.static_ranges);
        self.cache_capacity.set(readings.cache_capacity);
        self.cache_count.set(readings.cache_count);
        self.cache_size.set(readings.cache_size);
        let mut text = String::new();
        encode(&mut text, &self.registry).map(|()| text)
    }
}

fn bytes(registry: &mut Registry, name: &str, help: &str, metric: impl Metric) {
    registry.register_with_unit(name, help, Unit::Bytes, metric);
}

fn seconds(registry: &mut Registry, name: &str, help: &str, metric: impl Metric) {
    registry.register_with_unit(name, help, Unit::Seconds, metric);
}

#[derive(Debug)]
struct Uptime {
    since: Instant,
}

impl Collector for Uptime {
    fn encode(&self, mut encoder: DescriptorEncoder) -> fmt::Result {
        let uptime = ConstCounter::new(self.since.elapsed().as_secs());
        encoder
            .encode_descriptor(
                "uptime",
                "Uptime in seconds",
                Some(&Unit::Seconds),
                uptime.metric_type(),
            )
            .and_then(|metric| uptime.encode(metric))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// http 的测试里没看到的名字、类型、单位和分桶，都要和 hath-rust 一样。
    #[test]
    fn openmetrics_names_types_and_buckets_match_hath_rust() {
        let metrics = Metrics::default();
        metrics.response_finished(1_500, Duration::from_millis(40));
        metrics.file_received(Duration::from_secs(2));
        metrics.gallery_started();
        metrics.gallery_bytes(300);
        metrics.gallery_file_downloaded(Duration::from_secs(45));
        let readings = Readings {
            connections: 3,
            static_ranges: 2,
            cache_capacity: 10_000,
            cache_count: 7,
            cache_size: 4_200,
        };
        let text = metrics.encode(&readings).unwrap();
        for line in [
            "hath_cache_sent_duration_seconds_bucket{le=\"0.025\",version=\"HTTP/1.1\"} 0",
            "hath_cache_sent_duration_seconds_bucket{le=\"0.05\",version=\"HTTP/1.1\"} 1",
            "hath_cache_received_duration_seconds_bucket{le=\"2.5\",phase=\"Download\"} 1",
            "# TYPE hath_connections gauge",
            "hath_connections 3",
            "hath_cache_capacity_bytes 10000",
            "hath_download_count_total 1",
            "hath_download_file_count_total 1",
            "hath_download_size_bytes_total 300",
            "hath_download_duration_seconds_bucket{le=\"30.0\"} 0",
            "hath_download_duration_seconds_bucket{le=\"60.0\"} 1",
            "# TYPE hath_uptime_seconds counter",
            "hath_uptime_seconds_total 0",
        ] {
            assert!(text.lines().any(|have| have == line), "{line} missing from:\n{text}");
        }
        assert!(text.ends_with("# EOF\n"));
    }
}
