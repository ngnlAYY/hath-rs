# hath-gallery

[README.md](../../README.md) · [crates/hath-rpc/README.md](../hath-rpc/README.md) · [crates/hath-fetch/README.md](../hath-fetch/README.md) · [crates/hath-throttle/README.md](../hath-throttle/README.md)

画廊下载器：把用户在网站上排进队列的画廊下载到本地，对应官方客户端的 `GalleryDownloader`。服务器经 `servercmd` 叫一声（`start_downloader`），应用就调一次 `Downloader::run`。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Downloader { credentials, settings, rpc, fetcher, download_dir, metrics }` | 下载器，和它要用到的、由应用装配好的东西 |
| `Downloader::run()` | 把排着队的画廊都下载完，然后返回 |

## 行为

- 向服务器要下一个画廊的元数据：头部几行、文件清单、说明文字。文件清单的哈希是带着客户端密钥算的，对不上就不是服务器发给本客户端的，不用。
- 每个画廊在下载目录下有一个自己的目录，名字是标题后面跟着 gid 和分辨率；总长超过上限（`--max-filename-length`）时把标题截短，文件系统不接受带标题的名字时退回只有 gid 和分辨率的名字。
- 向服务器要来源是一个文件一个文件来的，中间隔 1 秒。同一个来源最多试 3 次；一次下载总共 5 分钟，其间对方最多可以沉默 10 秒。服务器给了 SHA-1 的文件，核对无误才算数。还没下完的文件叫“页码 + `.part`”，免得半截的文件被当成完整的；没下成、或者要退出时下载被半路丢下，就删掉它。
- 限速时一次下一个文件，速度是服务器给的上行限速；不限速时同时下 4 个，与 hath-rust 一样。`disable_download_bwm` 是不限速；与官方客户端一样，`disable_bwm`（上行不限速）时下载也跟着不限。
- 一个画廊最多从头到尾过 9 遍。失败过的来源上报给服务器，超过 50 个就不报了。
- 下载目录所在的磁盘快满了（设置里要求保留的空间之外，再留 1 GB 左右），就歇 5 分钟再看。
- 画廊下完之后，说明文字存成它目录里的 `galleryinfo.txt`。

## 源码结构

| 路径 | 内容 |
| --- | --- |
| `src/downloader/mod.rs` | 向服务器要排着队的画廊，一遍一遍地把文件过完 |
| `src/downloader/transfer.rs` | 把一个文件下载下来：取回内容，核对无误后放进画廊的目录 |
| `src/meta/mod.rs` | 服务器下发的画廊元数据的解析与核对 |

## 测试

`tests/downloader.rs` 对着一台本机上的假服务器：它既当 RPC 服务器，又当文件的来源，所以 `RpcClient` 不会去连真实的服务器。
