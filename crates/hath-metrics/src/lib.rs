//! 运行中的各种读数，按 OpenMetrics 的格式给出去。名字和含义与 hath-rust 的 /metrics 一致。

mod registry;

pub use registry::{Metrics, Readings};
