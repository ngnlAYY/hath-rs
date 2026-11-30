# hath-fetch

[README.md](../../README.md) · [crates/hath-rpc/README.md](../hath-rpc/README.md) · [crates/hath-http/README.md](../hath-http/README.md) · [crates/hath-gallery/README.md](../hath-gallery/README.md) · [crates/hath-site/README.md](../hath-site/README.md)

向外发起的 HTTP 请求：上游的图片服务器、别的客户端的测速数据、画廊里的文件、RPC，还有网站上的网页。各处共用一个 `Fetcher`：TLS 的配置、代理和本地地址的设定都在它身上。内部只依赖 `hath-protocol`（`User-Agent` 里的版本号）和 `hath-resolve`（把主机名解析成地址）。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Fetcher::new(proxy, local)` | `proxy` 是图片代理的地址，没有就是 `None`；`local` 是各条连接在本机的那一头 |
| `Fetcher::get(url, headers, limits, via_proxy)` | 发起一次 GET，对方的响应头回来后返回 `Incoming` |
| `Fetcher::page(url, headers, form, limits, via_proxy)` | 取一页网页，返回它的正文；`form` 不是 `None` 时把它当作表单 POST 过去 |
| `Incoming::length()`、`chunk()` | 对方声明的正文长度；正文的下一块。正文不足声明的长度就断了的话，`chunk` 报错 |
| `Limits { stall, total }` | 一次请求的两个时限：对方这么久不发来数据就放弃；从发起请求到读完正文总共最多这么久 |
| `Local { address, interface, dscp }` | 从哪个地址出门；只走哪块网卡（`SO_BINDTODEVICE`，只在 Linux 上有）；给出门的包打的 DSCP 标记 |
| `FetchError` | 没成的原因；`status()` 是对方拒绝时的 HTTP 状态码 |

## 行为

- 每个请求一条新连接，与官方客户端一样。连接是自己建的，所以出门的包从握手起就带着标记。
- 只走 IPv4：名字有几个 IPv4 地址就挨个试，直到连上一个。
- 连接时限 5 秒，连上、过代理、TLS 握手都算在里面。
- `get`：对方让去别处取的话最多跟 20 次，换了协议的不跟；不声明正文长度的响应不收。
- `page`：网页多半不声明长度，照收，最多读 1 MiB，当作 UTF-8；对方让去别处的话不跟，当作拒绝（`status()` 是那个 3xx）：`headers` 里可以有登录用的 cookie，不能带到别处去。
- 图片代理是 SOCKS5（名字交给代理去解析）或者 HTTP 代理的隧道。`via_proxy` 为真而经代理连不上时，直接去。
- HTTPS 的根证书编译在程序里，不读系统的证书库。
- 错误里从不写地址：地址里往往带着签名。

## 测试

`tests/fetcher.rs` 对着本地的假服务器和假代理。
