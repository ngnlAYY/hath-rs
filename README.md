# hath-rs

[Hentai@Home](https://e-hentai.org/hentaiathome.php) 客户端的 Rust 重写，兼容官方 Java 客户端 1.6.6（Build 181）的协议、CLI 参数（`--key=value` 与 hath-rust 短参数）、缓存布局、`client_login` 及日志命名；仅支持 Linux（`x86_64` / `aarch64` / `armv7` / `riscv64`）与 IPv4。

在官方功能之外额外支持：条件请求与范围请求、HTTP/3（实验性）、X25519MLKEM768 后量子密钥交换与证书压缩、Prometheus `/metrics`、免中转 NAT 穿透（TCP 打洞、NAT-PMP、UPnP 及设置页端口自动更新）、本地连接/带宽限额（写在配置文件里的可在运行中调整，无须重启）、TOML 配置、`--interface` 绑定与 DSCP 标记、同机多个客户端共用缓存目录（`--shared-cache`）。

| 路径 | 内容 |
| --- | --- |
| [apps/hath-rs](apps/hath-rs/README.md) | 客户端：选项与凭据、启动流程、NAT 穿透、例行事务、信号、磁盘布局、源码结构 |
| [crates/hath-protocol](crates/hath-protocol/src/lib.rs) | 无 I/O 协议核心：文件标识、签名、设置、请求路由、RPC 解析与官方对照测试（见 crate 文档注释） |
| [apps/hath-train](apps/hath-train/src/main.rs) | 发布构建的本机回环 PGO 训练负载，不进发行镜像（用法、负载与输出见 crate 文档注释） |
| [ops](ops/README.md) | Docker 与 Compose 部署、优雅停止与停机超时；[全选项配置示例](ops/config/examples/hath-rs.toml) |
| `Dockerfile`、`.github/workflows/` | 多阶段镜像定义、CI 与发布工作流 |
| `mise.toml`、`rust-toolchain.toml`、`.cargo/config.toml` | 工具链固定（1.100.1）、任务入口与交叉编译配置 |

## 构建与开发

预编译静态二进制与 `SHA256SUMS` 见 [Releases](https://github.com/ngnlAYY/hath-rs/releases)，或用 [mise](https://mise.jdx.dev) 从源码构建（`mise trust && mise install` 之后）：

```bash
mise tasks                         # 列出全部任务
mise run build                     # 原生静态 PGO 发布构建（中间产物在 target/pgo），产物 target/x86_64-unknown-linux-gnu/release/hath-rs
mise run verify                    # rust-version → fmt → clippy (-D warnings) → rustdoc → test
mise run test                      # 仅跑工作区测试
mise run cross <目标三元组>        # 交叉编译（armv7-unknown-linux-gnueabihf / riscv64gc-unknown-linux-gnu，无 PGO）
mise run cross-test <目标三元组>   # 交叉编译测试并经 QEMU 运行
cargo run --locked -p hath-rs -- --help
```

- 发布构建是静态链接的（需本机 `libc6-dev` 或 `glibc-static`），域名解析自己做（不依赖 NSS）：先看 `/etc/hosts`，再问 `--dns` 指名的服务器，默认是 Google 的 `8.8.8.8`、`8.8.4.4`，`--dns=system` 则问 `/etc/resolv.conf` 里的。
- 提交前须通过 `mise run verify`。`Cargo.toml` 全局启用 `unwrap_used = "deny"` / `expect_used = "deny"`（仅测试豁免）、`unused_must_use = "deny"`、`undocumented_unsafe_blocks = "deny"`（每个 `unsafe` 块前要有 `SAFETY` 注释；`hath-protocol` 与 `hath-train` 整个禁用 `unsafe`），Clippy 与 rustdoc 警告均视为失败。
- 注释使用中文，用户可见日志与帮助使用英文；测试只连接本机回环 mock 服务。

## CI 与发布

- [ci.yml](.github/workflows/ci.yml)：在 `master` 推送与 PR 上运行 `verify`（`x86_64`/`aarch64`）与 `cross-test`（`armv7`/`riscv64`）（[verify.yml](.github/workflows/verify.yml)）、依赖审计（`cargo audit`：有已知漏洞、不健全或被撤回的版本即失败）、四架构构建（[build.yml](.github/workflows/build.yml)）、预编译镜像验证（[image.yml](.github/workflows/image.yml)）与源码 `docker build`。
- [release.yml](.github/workflows/release.yml)：推送与 `Cargo.toml` 版本一致的 `v*` 标签（如 `git tag v0.2.0 && git push origin v0.2.0`）时发布四架构 `tar.gz`、`SHA256SUMS` 与多平台 `ghcr.io/ngnlayy/hath-rs` 镜像（含 `-` 为预发布，仅打版本标签）；先在这个标签上把 [verify.yml](.github/workflows/verify.yml) 的检查跑一遍，没过就不推镜像、不建 Release。首次发布需在 GitHub Package settings 将镜像设为 Public。

## 许可

本项目衍生自官方 Hentai@Home 客户端源码（Copyright 2008-2026 E-Hentai.org），以 GNU General Public License 第 3 版或更新版本（SPDX：`GPL-3.0-or-later`）发布，详见 [LICENSE](LICENSE)。
