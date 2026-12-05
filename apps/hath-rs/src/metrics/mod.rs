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
use prometheus_client::registry::{Registry, Unit};

type Labels = [(&'static str, &'static str); 1];

const HTTP_1_1: Labels = [("version", "HTTP/1.1")];
const FETCH_URL: Labels = [("phase", "FetchUrl")];
const DOWNLOAD: Labels = [("phase", "Download")];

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
    connections: Gauge<u64, AtomicU64>,
    static_ranges: Gauge<u64, AtomicU64>,
    cache_capacity: Gauge<u64, AtomicU64>,
    cache_count: Gauge<u64, AtomicU64>,
    cache_size: Gauge<u64, AtomicU64>,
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
        let mut registry = Registry::with_prefix("hath");

        let requests = Counter::default();
        let sent_bytes_family = Family::<Labels, Counter>::default();
        let sent_seconds_family =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(SENT_SECONDS));
        let received = Counter::default();
        let received_bytes = Counter::default();
        let received_seconds_family =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(RECEIVED_SECONDS));
        let connections = Gauge::<u64, AtomicU64>::default();
        let static_ranges = Gauge::<u64, AtomicU64>::default();
        let cache_capacity = Gauge::<u64, AtomicU64>::default();
        let cache_count = Gauge::<u64, AtomicU64>::default();
        let cache_size = Gauge::<u64, AtomicU64>::default();
        let galleries = Counter::default();
        let gallery_files = Counter::default();
        let gallery_bytes = Counter::default();
        let gallery_file_seconds = Histogram::new(GALLERY_FILE_SECONDS);

        registry.register("cache_sent", "Number of files sent", requests.clone());
        registry.register_with_unit(
            "cache_sent_size",
            "Number of bytes sent",
            Unit::Bytes,
            sent_bytes_family.clone(),
        );
        registry.register_with_unit(
            "cache_sent_duration",
            "Histogram of cache sent",
            Unit::Seconds,
            sent_seconds_family.clone(),
        );
        registry.register("cache_received", "Number of files received", received.clone());
        registry.register_with_unit(
            "cache_received_size",
            "Number of bytes received",
            Unit::Bytes,
            received_bytes.clone(),
        );
        registry.register_with_unit(
            "cache_received_duration",
            "Histogram of cache received",
            Unit::Seconds,
            received_seconds_family.clone(),
        );
        registry.register("connections", "Number of connections", connections.clone());
        registry.register("cache_count", "Number of files in cache", cache_count.clone());
        registry.register_with_unit(
            "cache_size",
            "Number of bytes in cache",
            Unit::Bytes,
            cache_size.clone(),
        );
        registry.register_with_unit(
            "cache_capacity",
            "Cache capacity",
            Unit::Bytes,
            cache_capacity.clone(),
        );
        registry.register("static_range", "Static range", static_ranges.clone());
        registry.register(
            "download_count",
            "Number of tasks received by downloader",
            galleries.clone(),
        );
        registry.register(
            "download_file_count",
            "Number of files downloaded",
            gallery_files.clone(),
        );
        registry.register_with_unit(
            "download_size",
            "Number of bytes downloaded",
            Unit::Bytes,
            gallery_bytes.clone(),
        );
        registry.register_with_unit(
            "download_duration",
            "Histogram of download",
            Unit::Seconds,
            gallery_file_seconds.clone(),
        );
        registry.register_collector(Box::new(Uptime { since: Instant::now() }));

        let sent_bytes = sent_bytes_family.get_or_create(&HTTP_1_1).clone();
        let sent_seconds = sent_seconds_family.get_or_create(&HTTP_1_1).clone();
        let fetch_url_seconds = received_seconds_family.get_or_create(&FETCH_URL).clone();
        let download_seconds = received_seconds_family.get_or_create(&DOWNLOAD).clone();

        Self {
            registry,
            requests,
            sent_bytes,
            sent_seconds,
            received,
            received_bytes,
            fetch_url_seconds,
            download_seconds,
            connections,
            static_ranges,
            cache_capacity,
            cache_count,
            cache_size,
            galleries,
            gallery_files,
            gallery_bytes,
            gallery_file_seconds,
        }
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
        encode(&mut text, &self.registry)?;
        Ok(text)
    }
}

#[derive(Debug)]
struct Uptime {
    since: Instant,
}

impl Collector for Uptime {
    fn encode(&self, mut encoder: DescriptorEncoder) -> fmt::Result {
        let uptime = ConstCounter::new(self.since.elapsed().as_secs());
        let metric = encoder.encode_descriptor(
            "uptime",
            "Uptime in seconds",
            Some(&Unit::Seconds),
            uptime.metric_type(),
        )?;
        uptime.encode(metric)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READINGS: Readings = Readings {
        connections: 3,
        static_ranges: 2,
        cache_capacity: 10_000,
        cache_count: 7,
        cache_size: 4_200,
    };

    #[test]
    fn openmetrics_names_and_latest_readings() {
        let metrics = Metrics::default();
        metrics.request_started();
        metrics.request_started();
        metrics.response_finished(1_500, Duration::from_millis(40));
        metrics.sources_fetched(Duration::from_millis(70));
        metrics.upstream_bytes(900);
        metrics.file_received(Duration::from_secs(2));
        metrics.gallery_started();
        metrics.gallery_bytes(300);
        metrics.gallery_file_downloaded(Duration::from_secs(45));

        let text = metrics.encode(&READINGS).unwrap();
        for line in [
            "# TYPE hath_cache_sent counter",
            "hath_cache_sent_total 2",
            "# UNIT hath_cache_sent_size_bytes bytes",
            "hath_cache_sent_size_bytes_total{version=\"HTTP/1.1\"} 1500",
            "# TYPE hath_cache_sent_duration_seconds histogram",
            "hath_cache_sent_duration_seconds_count{version=\"HTTP/1.1\"} 1",
            "hath_cache_sent_duration_seconds_bucket{le=\"0.025\",version=\"HTTP/1.1\"} 0",
            "hath_cache_sent_duration_seconds_bucket{le=\"0.05\",version=\"HTTP/1.1\"} 1",
            "hath_cache_received_total 1",
            "hath_cache_received_size_bytes_total 900",
            "hath_cache_received_duration_seconds_count{phase=\"FetchUrl\"} 1",
            "hath_cache_received_duration_seconds_bucket{le=\"2.5\",phase=\"Download\"} 1",
            "# TYPE hath_connections gauge",
            "hath_connections 3",
            "hath_cache_count 7",
            "hath_cache_size_bytes 4200",
            "hath_cache_capacity_bytes 10000",
            "hath_static_range 2",
            "hath_download_count_total 1",
            "hath_download_file_count_total 1",
            "hath_download_size_bytes_total 300",
            "hath_download_duration_seconds_bucket{le=\"60.0\"} 1",
            "hath_download_duration_seconds_bucket{le=\"30.0\"} 0",
            "# TYPE hath_uptime_seconds counter",
            "hath_uptime_seconds_total 0",
        ] {
            assert!(text.lines().any(|w| w == line), "{line} missing from:\n{text}");
        }
        assert!(text.ends_with("# EOF\n"));

        let updated = metrics.encode(&Readings { connections: 0, ..READINGS }).unwrap();
        assert!(updated.lines().any(|line| line == "hath_connections 0"));
    }
}
