# hath-throttle

[README.md](../../README.md) · [crates/hath-http/README.md](../hath-http/README.md) · [crates/hath-gallery/README.md](../hath-gallery/README.md)

限速：几路传输共用的一个漏桶，对应官方客户端的 `HTTPBandwidthMonitor`。上行和画廊下载各用各的。只用 tokio 的定时器，不依赖任何内部 crate，也不知道被限的是什么。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Throttle::new(bytes_per_second)` | 每秒放行这么多字节；0 表示不限速，得到 `None` |
| `Throttle::bytes_per_second()` | 设定的速率 |
| `Throttle::acquire(bytes).await` | 等到轮到这些字节 |

## 行为

- 不攒额度：闲了多久都不能突发，放行的字节在时间上均匀排开，先来的先走。
- 几路传输共用一个 `Throttle` 时，合起来不超过设定的速率。
- 还差不到 1 毫秒就轮到的不等。tokio 的定时器只准到 1 毫秒，比这短的觉睡下去就是一整毫秒；硬睡的话，限速定得高时远远够不到设定值。账照记，所以提前走的至多是 1 毫秒的量，长远看速率不变。
- 一次要多少字节由调用方定；上行一份数据该有多大，见 [crates/hath-http/README.md#限速](../hath-http/README.md#限速)。
