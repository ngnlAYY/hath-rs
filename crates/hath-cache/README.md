# hath-cache

[README.md](../../README.md) · [crates/hath-protocol/README.md](../hath-protocol/README.md) · [crates/hath-http/README.md](../hath-http/README.md) · [apps/hath-rs/README.md](../../apps/hath-rs/README.md)

磁盘上的文件缓存，对应官方客户端的 `CacheHandler` 和 `CachePruner`。只管文件在盘上的进出和账目；什么时候清点、淘汰、存清单，由 [apps/hath-rs/README.md](../../apps/hath-rs/README.md) 来叫。接口都是阻塞的磁盘操作，调用方放进阻塞线程里做。内部只依赖 `hath-protocol`（文件标识和设置）。

## 磁盘布局

`{cache}/{aa}/{bb}/{fileid}`，与官方客户端相同：`aabb` 是文件所属的 static range，即内容 SHA-1 的前 4 位十六进制数。文件的 mtime 充当“最近访问时间”，淘汰时据此找出最久没有人要的文件。缓存目录下名字不是两位十六进制数的东西不属于缓存，原样留着。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Cache::new(dir, settings)` | 打开缓存目录，记下里面有哪些 static range 目录等着清点。这时缓存已经能用，只是文件数和大小要等清点过才齐 |
| `Cache::resume(dir, settings, state_file)` | 同上，另外读回上次存下的清单：清点到哪个 static range，它里面的东西个数还对得上，就照清单算，不再一个一个地看 |
| `Cache::open(dir, settings)` | 打开，并且清点完才返回 |
| `scan(settings, workers)`、`scan_next(settings)` | 把还没清点的目录都清点完，同时做 `workers` 个；只清点下一个 |
| `scan_following(current, workers)` | 同 `scan`，只是每清点一个目录之前问 `current` 要一次现在的设置：一边服务一边清点时用，服务器中途新分配的 static range 不会照着旧设置被清掉 |
| `save(state_file)` | 把清单存盘。清点完之前也存：还没清点到的 static range 照读回来的上次那一份记，正在清点的那几个不记 |
| `open_file(file)` | 打开一个文件准备发送，同时记下这次访问；它不在、或者大小不对时是 `None` |
| `holds(file)`、`import(temp, file)`、`delete(file)` | 有没有这个文件（不算一次访问）；把校验过的临时文件收进来，先落盘再改名；删掉 |
| `mark_recently_accessed(file)`、`cycle_lru()` | 最近访问表，见下 |
| `prune(limit, pause)` | 淘汰，见下 |
| `count()`、`range_count()`、`size_with_overhead()` | 文件数；清点过的、有文件的 static range 数；估计的磁盘占用（平均每个文件多占半个块） |

## 清点

一个 static range 目录一个目录地做，几个目录可以同时做。列不出里面有什么的目录（读不了、出了 I/O 错误）与官方客户端、hath-rust 一样告警后跳过，里面的文件不算进缓存：不为一个目录让客户端起不来。残缺的、放错位置的、不在已分配 static range 里的文件会被删除，所以只能在登录成功、设置里已经有服务器下发的 static range 之后清点。设置里的 `verify_cache` 为真时，逐个文件核对 SHA-1。

## 最近访问表与淘汰

最近访问表有 2^20 格，每个文件对应某一格里的一位，置位表示它在最近一周内被访问过。每个文件大约每周只有头一次访问会去碰磁盘：那时它的 mtime 要是已经落后一周以上，就更新为现在。`cycle_lru` 每次清空 17 格，每十秒调用一次，整张表大约一周轮完一遍。

`prune(limit, pause)` 在缓存离上限不足 100 MiB 时，从最久没有人访问的 static range 里删掉最旧的一批文件，每删一个就调用一次 `pause` 让出磁盘：还在上限以内时歇 1 秒，与官方客户端一致；已经超出上限时，看文件、删文件花了多久就歇多久，删得多快看文件系统，不再固定每秒最多删 10 个。每删一个都重新看一次超没超出。返回值是过多久该再来看一次。清点完之前不淘汰。`limit` 必须是登录后服务器下发的缓存上限：传 0 等于要求把缓存清空。

## 清单

`save` 写下的清单记着各个 static range 里有多少文件、多大、最旧的是什么时候的，加上最近访问表；格式是自己的，末尾带着前面所有内容的 SHA-1，残缺的或者被改过的读不回来。它相当于官方客户端的 `pcache_*` 和 hath-rust 的 `cache_state.dat`。

## 源码结构

| 路径 | 内容 |
| --- | --- |
| `src/store/mod.rs` | `Cache`、账目、最近访问表、文件的进出 |
| `src/store/scan.rs` | 清点 |
| `src/store/prune.rs` | 淘汰 |
| `src/store/snapshot.rs` | 清单的读写 |
| `src/store/rounds.rs` | 收进来的文件一轮一轮地落盘：两轮之间至少隔 1 秒（空闲时来一个落一个），同一轮的同时落盘，文件系统把它们并进同一回日志提交 |
