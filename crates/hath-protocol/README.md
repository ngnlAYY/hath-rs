# hath-protocol

[README.md](../../README.md) · [crates/hath-rpc/README.md](../hath-rpc/README.md) · [crates/hath-http/README.md](../hath-http/README.md) · [crates/hath-cache/README.md](../hath-cache/README.md)

Hentai@Home 协议里不涉及 I/O 的部分：文件标识、签名、设置、入站请求和 RPC 答复的解析。不发请求，不读文件，不读配置；不依赖任何内部 crate。

每一项的结果都必须与官方 Java 客户端 1.6.6（Build 181）一致：签名差一个字节，服务器和访客就都不认。

## 接口

| 接口 | 说明 |
| --- | --- |
| `CLIENT_BUILD`、`CLIENT_VERSION` | 报给服务器的 build 号（181）和所兼容的官方版本（`1.6.6`）。服务器据 build 号判断客户端的能力，所以它必须等于所兼容的官方版本 |
| `hvfile::HvFile` | 一个缓存文件的身份：内容的 SHA-1、字节数、可选的分辨率和类型。文本形式（fileid）是 `{sha1}-{size}-{xres}-{yres}-{type}`，没有分辨率时是 `{sha1}-{size}-{type}`。`static_range` 是哈希的前 4 位十六进制数，`local_path` 是它在缓存目录里的位置 |
| `hvfile::FileType` | 八种文件类型（`jpg`、`png`、`gif`、`mp4`、`wbm`、`wbp`、`avf`、`jxl`）和各自的 `Content-Type` |
| `sign::Credentials` | 客户端 ID 和密钥，以及密钥参与的各种 SHA-1 签名：RPC 请求的查询串（`rpc_query`）、RPC 答复的签名（`response_signature`）、`/h/` 请求的 keystamp（`verify_keystamp`，签发时间距服务器时间不到 900 秒）、`/servercmd/` 与 `/t/` 的签名（`verify_servercmd`、`verify_speedtest`）、向上游取文件时的 `Hath-Request` 头（`hath_request`） |
| `settings::Settings` | 运行期设置，初值是官方客户端的默认值。`apply` 应用服务器下发的一条，照官方客户端的宽松办法（开关不是 `true` 就算 `false`，读不懂的地址跳过）；`apply_strict` 应用人写下的一条，写错了的不收；`update` 逐行应用服务器下发的 `key=value`，返回没有被应用的行和原因 |
| `request::route` | 一个 GET/HEAD 请求经过校验后的去向（`Route`），见下表 |
| `rpc::parse_response` | 校验一次 RPC 的答复（首行是状态和签名），返回其后的数据行；不成时是 `RpcError` |

## 入站请求的去向

| 地址 | 去向 |
| --- | --- |
| `/h/{fileid}/{additional}/{filename}` | 发一个文件。`additional` 是分号分隔的 `key=value`，其中的 `keystamp` 不对一律 403；fileid 不合规，或者缺 `fileindex`、`xres`，404 |
| `/t/{size}/{time}/{key}` | 发 `size` 字节的随机数据（测速）；签名不对 403 |
| `/servercmd/{command}/{additional}/{time}/{key}` | 执行命令。只有 RPC 服务器发来、签名也对才执行，否则 403 |
| `/favicon.ico`、`/robots.txt` | 主站的图标；`robots.txt` |
| `/h/`、`/t/` 开头而段数不够 | 400 |
| 其余 | 404 |

命令有六种：`still_alive`、`speed_test`、`threaded_proxy_test`、`refresh_settings`、`start_downloader`、`refresh_certs`；不认识的，或者参数不全的，是 `Command::Invalid`。地址不做百分号解码，只还原小写的 `%3d`，与官方客户端一样。

## 对照测试

`tests/golden.rs` 逐条对照 `tests/golden/vectors.tsv`，里面的期望值是用官方客户端的真实代码算出来的。生成它的程序是 Java 写的，不放在这个只有 Rust 的仓库里；要增补向量时从历史里取：

```bash
git show 60d7558:crates/hath-protocol/tests/golden/Golden.java
```

对照测试失败，说明行为偏离了官方客户端：该改的是实现，不是期望值。
