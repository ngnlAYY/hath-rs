# hath-train

[README.md](../../README.md) · [apps/hath-rs/README.md](../hath-rs/README.md)

`hath-rs` 发布构建的本机回环 PGO 训练负载（由 `mise run build` 调用，不进发行镜像）：启动插桩后的 `hath-rs` 向本机假服务器注册，模拟访客取文件并优雅退出以写出剖面；任一步骤或字节校验失败即报错退出。

用法：`hath-train <插了桩的 hath-rs>`。失败时先打印客户端临时目录下 `client.out` 的末尾 20 行（每行以 `hath-rs: ` 开头），再打印错误（`hath-train: ` 开头）。

## 训练负载

- **缓存与上游文件**：预置 15 个缓存文件（4 KiB、128 KiB、512 KiB 各 4 个；2 MiB 2 个；8 MiB 1 个），另在假上游放置 16 个 1 MiB 文件供首次访问回源。
- **访客（每种方式 4 路并发，共 2,000+ 请求 / ~2 GiB）**：TLS 1.3 会话复用 × 8 轮、TLS 1.3 完整握手 × 3 轮、TLS 1.3 X25519 + ChaCha20 × 1 轮、TLS 1.2 × 1 轮、HTTP/3 × 4 轮。
- **未覆盖**：非本地限速、防洪、TLS 回源、画廊下载、大缓存清点与测速命令。

## 输出

全部成功后才打印（stdout，每行以 `hath-train: ` 开头）：每种访问方式一行，依次是请求数、MiB、续用的握手数、用时 ms、客户端进程的 CPU 时间（user + system，ms，读自 `/proc`）；末行是客户端收尾时的内存峰值（`VmHWM`）。

```text
hath-train: TLS 1.3, sessions resumed: <请求数> requests, <n> MiB, <续用数> handshakes resumed, <n> ms, client CPU <user> + <system> ms
hath-train: TLS 1.3, full handshakes: ...（另外三种：TLS 1.3, X25519 and ChaCha20 / TLS 1.2 / HTTP/3，格式同上）
hath-train: client peak memory: <n> kB
```

“会话复用”一种的续用数为 0 时即报错；CPU 一段与内存峰值在读不到 `/proc` 时省略。

## 源码

| 文件 | 职责 |
| --- | --- |
| `src/main.rs` | 参数、拉起并看守插桩客户端（启动超时与优雅退出各 60 秒）、汇总输出 |
| `src/backend/mod.rs` | 本机假 H@H RPC 服务器与上游文件源 |
| `src/identity/mod.rs` | 公开测试私钥的 RSA-2048 自签名证书与 PKCS#12 |
| `src/stock/mod.rs` | 随机缓存与上游文件生成 |
| `src/visitor/mod.rs` | 五种 TLS/HTTP/3 并发访客、响应校验与用时、CPU 统计 |
