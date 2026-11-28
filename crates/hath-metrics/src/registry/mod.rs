//! 各种读数登记在一处：发生了什么由各处报上来，写出来时再把当时的状况一并填上。
//!
//! 名字、单位和分桶都照 hath-rust 的来，为它做的看板可以原样接着用。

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

/// 本客户端只说 HTTP/1.1。hath-rust 按协议的版本分开记，这个标签照样带着。
const HTTP_1_1: Labels = [("version", "HTTP/1.1")];

/// 向上游取一个文件的两步：问服务器去哪里取，然后下载。
const FETCH_URL: Labels = [("phase", "FetchUrl")];
const DOWNLOAD: Labels = [("phase", "Download")];

const SENT_SECONDS: [f64; 13] =
    [0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0, 30.0];
const RECEIVED_SECONDS: [f64; 9] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
const GALLERY_FILE_SECONDS: [f64; 9] = [0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

/// 写出来的那一刻才去量的状况。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readings {
    /// 正在处理的连接数。
    pub connections: u64,
    /// 缓存里有文件的 static range 有几个。
    pub static_ranges: u64,
    /// 缓存的上限，字节。
    pub cache_capacity: u64,
    /// 缓存里的文件数。
    pub cache_count: u64,
    /// 缓存占的字节数。
    pub cache_size: u64,
}

/// 运行中记下的各种读数，可以按 OpenMetrics 的格式写出来。
pub struct Metrics {
    registry: Registry,
    requests: Counter,
    sent_bytes: Family<Labels, Counter>,
    sent_seconds: Family<Labels, Histogram>,
    received: Counter,
    received_bytes: Counter,
    received_seconds: Family<Labels, Histogram>,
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
    /// 从零开始记；运行了多久也从这一刻算起。
    pub fn new() -> Self {
        let mut registry = Registry::with_prefix("hath");

        let requests = Counter::default();
        let sent_bytes = Family::<Labels, Counter>::default();
        let sent_seconds =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(SENT_SECONDS));
        let received = Counter::default();
        let received_bytes = Counter::default();
        let received_seconds =
            Family::<Labels, Histogram>::new_with_constructor(|| Histogram::new(RECEIVED_SECONDS));
        let connections = Gauge::<u64, AtomicU64>::default();
        registry.register("cache_sent", "Number of files sent", requests.clone());
        registry.register_with_unit(
            "cache_sent_size",
            "Number of bytes sent",
            Unit::Bytes,
            sent_bytes.clone(),
        );
        registry.register_with_unit(
            "cache_sent_duration",
            "Histogram of cache sent",
            Unit::Seconds,
            sent_seconds.clone(),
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
            received_seconds.clone(),
        );
        registry.register("connections", "Number of connections", connections.clone());

        let static_ranges = Gauge::<u64, AtomicU64>::default();
        let cache_capacity = Gauge::<u64, AtomicU64>::default();
        let cache_count = Gauge::<u64, AtomicU64>::default();
        let cache_size = Gauge::<u64, AtomicU64>::default();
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

        let galleries = Counter::default();
        let gallery_files = Counter::default();
        let gallery_bytes = Counter::default();
        let gallery_file_seconds = Histogram::new(GALLERY_FILE_SECONDS);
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

        Self {
            registry,
            requests,
            sent_bytes,
            sent_seconds,
            received,
            received_bytes,
            received_seconds,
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

    /// 来了一个请求。
    pub fn request_started(&self) {
        self.requests.inc();
    }

    /// 一个响应结束了：正文送出了 bytes 字节，从收到请求算起用了 took。
    pub fn response_finished(&self, bytes: u64, took: Duration) {
        self.sent_bytes.get_or_create(&HTTP_1_1).inc_by(bytes);
        self.sent_seconds.get_or_create(&HTTP_1_1).observe(took.as_secs_f64());
    }

    /// 服务器答复了一个文件该去哪里取，用了 took。
    pub fn sources_fetched(&self, took: Duration) {
        self.received_seconds.get_or_create(&FETCH_URL).observe(took.as_secs_f64());
    }

    /// 从上游收下了 bytes 字节。
    pub fn upstream_bytes(&self, bytes: u64) {
        self.received_bytes.inc_by(bytes);
    }

    /// 从上游取到了一个完好的文件，下载用了 took。
    pub fn file_received(&self, took: Duration) {
        self.received.inc();
        self.received_seconds.get_or_create(&DOWNLOAD).observe(took.as_secs_f64());
    }

    /// 开始下载一个画廊。
    pub fn gallery_started(&self) {
        self.galleries.inc();
    }

    /// 画廊下载器收下了 bytes 字节。
    pub fn gallery_bytes(&self, bytes: u64) {
        self.gallery_bytes.inc_by(bytes);
    }

    /// 画廊里的一个文件下载好了，用了 took。
    pub fn gallery_file_downloaded(&self, took: Duration) {
        self.gallery_files.inc();
        self.gallery_file_seconds.observe(took.as_secs_f64());
    }

    /// 把所有读数按 OpenMetrics 的文本格式写出来；readings 是此刻的状况。
    pub fn encode(&self, readings: &Readings) -> Result<String, fmt::Error> {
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

/// 运行了多久：写出来的时候现算。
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
    fn everything_is_written_under_the_names_hath_rust_uses() {
        let metrics = Metrics::new();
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
            assert!(text.lines().any(|written| written == line), "{line} is missing from:\n{text}");
        }
        assert!(text.ends_with("# EOF\n"), "{text}");
    }

    #[test]
    fn the_state_of_things_is_the_one_given_last() {
        let metrics = Metrics::new();
        metrics.encode(&READINGS).unwrap();

        let text = metrics.encode(&Readings { connections: 0, ..READINGS }).unwrap();

        assert!(text.lines().any(|line| line == "hath_connections 0"), "{text}");
    }
}
