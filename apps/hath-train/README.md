# hath-train

[README.md](../../README.md) · [apps/hath-rs/README.md](../hath-rs/README.md)

`hath-rs` 发布构建的本机回环 PGO 训练负载（由 `mise run build` 调用，不进发行镜像）。启动插桩后的 `hath-rs` 向本机假服务器注册，模拟访客取文件并优雅退出以写出剖面；任一步骤或字节校验失败即报错退出。

用法：`hath-train <插了桩的 hath-rs>`（失败时打印客户端临时目录下 `client.out` 末尾 20 行）。

## 训练负载

- **缓存与上游文件**：预置 15 个缓存文件（4 KiB、128 KiB、512 KiB 各 4 个；2 MiB 2 个；8 MiB 1 个），另在假上游放置 16 个 1 MiB 文件供首次访问回源。
- **访客并发（每组 4 路并发，共 2,000+ 请求 / ~2 GiB）**：
  - TLS 1.3 会话复用 × 8 轮
  - TLS 1.3 完整握手 × 3 轮
  - TLS 1.3 X25519 + ChaCha20 × 1 轮
  - TLS 1.2 × 1 轮
  - HTTP/3 × 4 轮
- **证书与未覆盖路径**：使用 RSA-2048 测试证书（`src/identity/mod.rs`）；非本地限速、防洪、TLS 回源、画廊下载、大缓存清点与测速命令不在此训练范围内。

| 文件 | 职责 |
| --- | --- |
| `src/main.rs` | 启停插桩客户端、组织训练与汇总结果 |
| `src/backend/mod.rs` | 本机假 H@H RPC 服务器与上游文件源 |
| `src/identity/mod.rs` | RSA-2048 证书与 PKCS#12 生成 |
| `src/stock/mod.rs` | 随机缓存与上游文件生成 |
| `src/visitor/mod.rs` | 五类 TLS/HTTP/3 并发访客与响应校验 |
