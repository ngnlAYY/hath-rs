# hath-http

[README.md](../../README.md) · [apps/hath-rs/README.md](../../apps/hath-rs/README.md) · [crates/hath-protocol/README.md](../hath-protocol/README.md) · [crates/hath-cache/README.md](../hath-cache/README.md) · [crates/hath-throttle/README.md](../hath-throttle/README.md) · [crates/hath-metrics/README.md](../hath-metrics/README.md)

对外提供文件的 HTTPS 服务，对应官方客户端的 `HTTPServer`、`HTTPSession` 和各个 `HTTPResponseProcessor`。接受连接，在每条连接上经 TLS 答复一个 HTTP/1.1 请求；开了 HTTP/3 的话，同样的请求也经 QUIC 答复。请求的去向和签名的校验在 [crates/hath-protocol/README.md](../hath-protocol/README.md)；这里管的是准入、握手、响应、限速，以及本地没有的文件向上游取。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Server::start(listener, p12, context)` | 开始在 `listener` 上接受连接；`p12` 是服务器签发的证书。一开始只有 RPC 服务器连得进来 |
| `Server::allow_normal_connections()` | 启动流程走完了，从现在起接受所有人的连接 |
| `Server::stop_listening()`、`stopped_listening()`、`open_connections()` | 不再接受新连接，已经在处理的请求不受影响；等到不再接受为止；正在处理的连接数 |
| `Server::certificate_expiry()`、`refresh_certificate()` | 现在出示的证书何时到期；向服务器取一张新的换上，已经建立的连接不受影响 |
| `Server::local_addr()` | 实际监听的地址 |
| `Context` | 服务要用到的、由应用装配好的东西：凭据、设置、缓存、RPC、出站的 HTTP 客户端、临时目录、几个开关、读数、本机的限制、HTTP/3 用的 UDP 套接字 |
| `LocalLimits` | 本机自己定的限制：连接数（一共、每个地址）和上行（一共、每条连接）；0 是不限 |
| `MetricsAccess` | `/metrics` 给谁看：谁也不给；本机和本地网络；出示了口令的请求 |
| `TEMP_FILE_PREFIX` | 临时文件名的前缀 `proxyfile_`，与官方客户端一致 |

## 准入

| 对端 | 怎么认 | 待遇 |
| --- | --- | --- |
| RPC 服务器 | 来源地址在服务器下发的列表里；`disable_ip_origin_check` 时谁都算 | 启动期间也能连进来，不受连接数和防洪的限制，可以下达 `servercmd` |
| 本地 | 回环、私有、链路本地地址，或者就是本客户端自己的公网地址 | 不受连接数、防洪和限速的限制 |
| 其余 | — | 都受 |

- 启动流程走完之前只接受 RPC 服务器的连接。
- 连接数的上限是服务器那一套：没有手动指定时按限速推算，20 + 限速（字节/秒）/ 10000，最多 500。超过就回绝；接受一条连接时已经过了上限的八成，就告诉服务器一声，请它少派一些，最多每 30 秒说一次。
- 防洪：每个地址一个计数，每来一条连接加一，距上次连接每过一整秒减一；超过 10 就把这个地址封 60 秒。
- 本机自己定的连接数上限另算，排在防洪前面：满了就回绝，不向服务器报信，也不算这个地址连得太勤。
- 被回绝的连接可以来得像洪水：同一种告警 10 秒才说一次，其间有多少次没有说，下一次一并报。
- HTTP/3 一条连接上可以接着来许多个请求，所以过闸的是请求：每个请求占一个连接数，防洪也照请求算。

## 连接与握手

- 一条连接只答一个请求。对端 10 秒之内不把 TLS 握手做完、不把请求头发完就断开；一条连接最多存在 180 秒，执行 `servercmd` 的最多 1800 秒。
- TLS 1.2 和 1.3。密码套件由这一头来挑：这台机器算 AES 有硬件帮忙就先 AES，没有就先 ChaCha20；对端最想用 ChaCha20 的话依它。
- 密钥交换是 aws-lc 会的那几组：X25519、P-256、P-384，和后量子的 X25519MLKEM768。用哪一组依对端的喜好。
- 对端收得了压缩过的证书就压了再发（brotli、zlib）。
- 证书是服务器签发的 PKCS#12，口令是客户端密钥。`sni_strict` 时只出示给要对了名字的对端，拿着地址挨个试的扫描器看不到它。
- HTTP/3（`src/server/quic.rs`）照 hath-rust 的做法来，算是实验性的；开了之后 TCP 那边的响应带 `Alt-Svc` 头，告诉对端 UDP 的哪个端口上也能来要。

## 响应

| 请求 | 响应 |
| --- | --- |
| `/h/…`，请求方手里的那一份还能用（`If-None-Match`） | 304 |
| `/h/…`，缓存里有 | 200，只要其中一段时 206；带 `ETag`、`Cache-Control: public, max-age=31536000, immutable`、`Accept-Ranges` 和 `Content-Disposition` |
| `/h/…`，缓存里没有 | 向上游取，边下边转，见下；这时不理会 `Range` |
| `/t/…` | 随机数据 |
| `/servercmd/…` | 执行命令：报平安、测速、向另一个客户端取测速数据、刷新设置、换证书、叫画廊下载器开工 |
| `/metrics` | 给看的对端得到 OpenMetrics 的读数；不给看的得到的与随便一个没有的地址一样 |
| `/favicon.ico`、`/robots.txt` | 301 到主站的图标；`Disallow: /` |
| GET、HEAD 之外的方法 | 405 |

条件请求和范围请求（`src/server/conditional.rs`，RFC 9110）是官方客户端没有的。只认 GET 上单独一段的 `bytes` 范围；`If-Range` 对不上、写法不认识、范围落在文件之外，都当作没有 `Range` 头，照常发整个文件。`ETag` 取内容 SHA-1 的前 8 位十六进制数，与 hath-rust 一样。

缓存里的文件一块一块地读了发（一块多大见[限速](#限速)）。要读的那一块在页缓存里是现成的，就在处理连接的线程上直接取（Linux 的 `preadv2` 加 `RWF_NOWAIT`），要等磁盘的才交给阻塞线程池；文件系统不认这种读法的（tmpfs、overlayfs），每一块都交给阻塞线程池。交给阻塞线程池的时候，顺带请内核把要送的那一段剩下的部分（最多 2 MiB）一并读进来（`posix_fadvise` 的 `WILLNEED`）：内核自己每回只预读 128 KiB 上下，几个访客同时读不同的冷文件时，机械盘的磁头在它们之间来回跑。

发缓存里的文件时顺带核对它的 SHA-1，条件是：这个文件这一周头一次被访问，发的是整个文件，设置里没有 `disable_file_verification`，而且距上一次这样的核对满 2 秒。都送出去之后发现内容不对，就把文件从缓存里删掉，下次有人要时重新向上游取。

## 向上游取文件

本地没有的文件（`src/server/relay.rs`，对应官方客户端的 `ProxyFileDownloader`）：问服务器去哪里取，挨个来源去要；上游的响应头回来、声明的长度对得上，就开始答复，边下载边转给请求方。下完并核对 SHA-1 无误后收进缓存。

- 同一个文件同时有几个请求来要时，只取一回；请求方中途走了，下载也照样做完。
- 整个下载的时限是 300 秒，上游最多可以沉默 30 秒；中途断了就换下一个来源，接着已经收下的部分继续，总共最多向上游要 3 次。写不进临时文件（比如磁盘满了）就不再要：换个来源也一样写不进去。
- 已经到了的几块攒成一批（64 KiB 上下）再写进临时文件：写一回要等阻塞线程一个来回，读的那一边也要醒一回。只攒已经到了的，下一块还在路上就先把攒下的写下去，请求方不会因此晚收到。
- 临时文件在 `Context::temp_dir` 里，名字以 `proxyfile_` 开头。
- 请求带着 `Hath-Request` 头，上游凭它确认请求来自本客户端。

## 限速

一份正文要过下面几道（`src/throttle/`），各算各的，一块数据要一道一道都轮到：

| 哪一道 | 谁共用 | 不管谁 |
| --- | --- | --- |
| 本机定的每条连接的上行（`LocalLimits::upload_per_connection`） | 每条连接各有一道 | RPC 服务器、本地的对端 |
| 本机定的上行（`LocalLimits::upload`） | 所有连接 | RPC 服务器、本地的对端 |
| 服务器定的上行（设置里的 `throttle_bytes`；`disable_bwm` 时没有） | 所有连接 | 本地的对端 |

一次读取并发送的数据最多 64 KiB，与官方客户端的文件缓冲一样大；限速时一份数据大约是一个时间片（1/50 秒）的额度，不小于 1460 字节。数据轮到了才从磁盘读，对端不收的时候不会把文件读进内存攒着；一块数据 30 秒还轮不上送，就认定对端不再读了。与官方客户端一样，限速在启动时定下来就不再变。

## 源码结构

| 路径 | 内容 |
| --- | --- |
| `src/admission/` | 对端的分类、闸门、防洪；`seats.rs` 是本机定的连接数上限 |
| `src/cert/` | 解开 PKCS#12、握手时出示哪张证书；`x509.rs` 从证书里读到期时间和名字 |
| `src/limits/` | `LocalLimits` |
| `src/throttle/` | 一份正文要过哪几道限速，一份数据该有多大 |
| `src/server/mod.rs` | `Server` 与 `Context`：接受连接，服务一条连接 |
| `src/server/tls.rs` | TLS 握手用的配置 |
| `src/server/quic.rs`、`udp.rs` | HTTP/3；发出去的包留得住 DSCP 标记的 UDP 套接字 |
| `src/server/response.rs`、`conditional.rs` | 一个请求该得到什么响应；条件请求与范围请求 |
| `src/server/body.rs`、`source.rs` | 响应的正文；流式正文的来源（缓存里的文件、正在下载的文件、随机数据） |
| `src/server/relay.rs` | 向上游取文件 |
| `src/server/proxy_test.rs`、`metrics_access.rs` | `threaded_proxy_test`；`/metrics` 给谁看 |

## 测试

`tests/server.rs` 起真的 `Server`，经真实的 TLS 连接去试。测试里的客户端都从 127.0.0.1 连过来，它算不算 RPC 服务器，取决于设置里的 `rpc_server_ip` 写的是不是这个地址；RPC 服务器总是设成本机上的某个地址，这样 `RpcClient` 无论如何都不会去连真实的服务器。
