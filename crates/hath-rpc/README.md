# hath-rpc

[README.md](../../README.md) · [crates/hath-protocol/README.md](../hath-protocol/README.md) · [crates/hath-fetch/README.md](../hath-fetch/README.md)

与 H@H 服务器之间的 RPC：选择服务器、发出带签名的请求、校验带签名的响应。签名和答复的解析在 `hath-protocol`，请求经 `hath-fetch` 发出；本 crate 管的是选哪台服务器、失败了怎么办，并把服务器下发的设置写进各处共用的 `Settings`。

## 接口

`RpcClient::new(credentials, settings, fetcher)`，其余都是它的方法：

| 方法 | 说明 |
| --- | --- |
| `server_stat` | 向服务器同步时钟，并取得它要求的最低 build 和当前的官方 build |
| `login` | 登录并应用服务器下发的设置。**只能在启动时调用**：服务器会借此重置本客户端的会话，运行中调用会让客户端掉线 |
| `certificate` | 取回服务器为本客户端签发的证书：PKCS#12，口令是客户端密钥 |
| `refresh_settings` | 重新取一遍设置并应用 |
| `start`、`stop` | 启动完成，请服务器回连测试，通过后把本客户端登记到网络里；要下线了 |
| `suspend`、`resume` | 请服务器暂时不要把请求派过来；恢复派发 |
| `still_alive`、`still_alive_and_resume` | 定期报到；报到，同时请服务器恢复派发 |
| `notify_overload` | 入站连接数快到上限了，请服务器暂时少派一些请求过来 |
| `blacklist(window)` | 最近这么久之内被列入黑名单的文件 |
| `static_range_fetch`、`downloader_fetch` | 本地没有的文件可以从哪些地址取；画廊里的一个文件可以从哪个地址下载 |
| `fetch_queue`、`report_download_failures` | 下一个排队等待下载的画廊的元数据（这个接口的答复没有签名，原样返回）；上报画廊下载中失败过的来源 |
| `forgive_failed_server` | 给失败过的服务器一次重新被选中的机会 |

## 行为

- 服务器不止一台：一直用同一台，直到它失败；失败了记下它，换一台（只剩它一台时仍然用它）。服务器还没有下发列表时，用默认的域名 `rpc.hentaiathome.net`。
- 每次 RPC 最多发出 3 个 HTTP 请求，与官方客户端一致；与 hath-rust 一样，每失败一次就换一台服务器再试，一台不出声的服务器占不满三次。每一次都重新签名。
- 服务器说签名用的时间过期时，同步时钟后再试一次。
- 答复最大 10 MiB：RPC 走明文 HTTP，不能让中间人撑爆内存。签名对不上的答复不采信。
- 请求时限 600 秒：服务器处理启动完成的通知时要先回连测试，答复会很慢。只问文件在哪里的 `static_range_fetch`、`downloader_fetch` 只等 30 秒：服务器只是查一下，前者还有访客在等着。
- RPC 从不走图片代理：服务器把请求的来源地址当作本客户端的公网地址。

## 测试

`tests/client.rs` 对着一台本地的假 RPC 服务器。凡是用到 `RpcClient` 的测试，设置里的 RPC 服务器都指向本机：不然它会去连默认的域名，也就是真实的服务器。
