//! 限速：几路传输共用的一个漏桶。上行和画廊下载各用一个，对应官方客户端的 HTTPBandwidthMonitor。

mod bucket;

pub use bucket::Throttle;
