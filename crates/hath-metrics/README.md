# hath-metrics

[README.md](../../README.md) · [crates/hath-http/README.md](../hath-http/README.md) · [crates/hath-gallery/README.md](../hath-gallery/README.md)

运行中的各种读数，按 OpenMetrics 的文本格式写出来。名字、单位和分桶都照 hath-rust 的 `/metrics` 来，为它做的看板可以原样接着用。本 crate 只记数和编码：读数挂在哪个地址上、给谁看，由 [crates/hath-http/README.md](../hath-http/README.md) 管。不依赖任何内部 crate。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Metrics::new()` | 从零开始记；运行了多久也从这一刻算起 |
| `request_started()`、`response_finished(bytes, took)` | HTTPS 服务：来了一个请求；一个响应结束了 |
| `sources_fetched(took)`、`upstream_bytes(bytes)`、`file_received(took)` | 向上游取文件：服务器答复了去哪里取；收下了这么多字节；取到了一个完好的文件 |
| `gallery_started()`、`gallery_bytes(bytes)`、`gallery_file_downloaded(took)` | 画廊下载器：开始下载一个画廊；收下了这么多字节；一个文件下载好了 |
| `encode(&Readings)` | 把所有读数写成文本。`Readings` 是写的那一刻才知道的状况：连接数、static range 数、缓存的上限、文件数和大小 |

## 读数

写出来时都带前缀 `hath_`；带单位的名字后面跟着 `_bytes` 或 `_seconds`，计数器再跟 `_total`，比如 `hath_cache_sent_size_bytes_total`。

| 名字 | 种类 | 含义 |
| --- | --- | --- |
| `cache_sent` | 计数器 | 来的请求数 |
| `cache_sent_size` | 计数器（字节），带标签 `version` | 正文送出的字节数 |
| `cache_sent_duration` | 直方图（秒），带标签 `version` | 从收到请求到响应结束用了多久 |
| `cache_received` | 计数器 | 从上游取到的完好的文件数 |
| `cache_received_size` | 计数器（字节） | 从上游收下的字节数 |
| `cache_received_duration` | 直方图（秒），标签 `phase` 是 `FetchUrl` 或 `Download` | 向服务器打听来源、下载，各用了多久 |
| `connections` | 量表 | 正在处理的连接数 |
| `cache_count`、`cache_size`、`cache_capacity` | 量表 | 缓存里的文件数、占用的字节数、上限 |
| `static_range` | 量表 | 有文件的 static range 数 |
| `download_count`、`download_file_count`、`download_size` | 计数器 | 画廊下载器接到的画廊数、下好的文件数、收下的字节数 |
| `download_duration` | 直方图（秒） | 画廊里一个文件下载用了多久 |
| `uptime` | 计数器（秒） | 运行了多久 |

改名字、单位或者分桶，等于让现成的看板对不上：`src/registry/mod.rs` 里有一条测试逐行对着 hath-rust 用的名字。
