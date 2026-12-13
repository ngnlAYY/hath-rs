# hath-rs

[Hentai@Home](https://e-hentai.org/hentaiathome.php) 客户端的 Rust 重写，兼容官方 Java 客户端 1.6.6（Build 181）协议、CLI 参数（`--key=value` 与 hath-rust 短参数）、缓存布局、`client_login` 及日志命名；仅支持 IPv4（Linux `x86_64` / `aarch64` / `armv7` / `riscv64`）。

在官方功能之外额外支持：条件请求与范围请求、HTTP/3（实验性）、X25519MLKEM768 后量子密钥交换与证书压缩、Prometheus `/metrics`、免中转 NAT 穿透（TCP 打洞、NAT-PMP、UPnP 及设置页端口自动更新）、本地连接/带宽限额（写在配置文件里的可在运行中调整，无须重启）、TOML 配置、`--interface` 绑定与 DSCP 标记。

## 文档索引

| 主题 | 位置 |
| --- | --- |
| 启动流程、信号与磁盘布局 | [apps/hath-rs/README.md](apps/hath-rs/README.md) |
| 配置示例（全选项 / 最简） | [ops/config/examples/hath-rs.toml](ops/config/examples/hath-rs.toml) · [ops/config/examples/minimal.toml](ops/config/examples/minimal.toml) |
| Docker Compose 示例 | [ops/compose/examples/docker-compose.yml](ops/compose/examples/docker-compose.yml) · [ops/compose/examples/minimal.yml](ops/compose/examples/minimal.yml) |
| 优雅退出与容器停机超时 | [ops/README.md](ops/README.md) |
| PGO 训练负载 | [apps/hath-train/README.md](apps/hath-train/README.md) |

## 运行与部署

预编译静态二进制与 `SHA256SUMS` 见 [Releases](https://github.com/ngnlAYY/hath-rs/releases)，或使用 [mise](https://mise.jdx.dev) 从源码构建：

```bash
mise trust && mise install
mise run build
target/x86_64-unknown-linux-gnu/release/hath-rs --help
```

- **凭据与目录**：凭据取自环境变量 `HATH_CLIENT_ID` / `HATH_CLIENT_KEY`、`<data-dir>/client_login` 或终端交互输入；五个默认目录（`data`、`cache`、`tmp`、`download`、`log`）位于当前工作目录下。
- **静态构建与 DNS**：`mise run build` 通过 PGO 生成静态链接二进制（需本机 `libc6-dev` 或 `glibc-static`），仅解析 `/etc/hosts` 与 `/etc/resolv.conf`（不依赖 NSS）。
- **NAT 穿透参数**：`--nat-forward`（NAT-PMP/UPnP 转发）、`--nat-punch`（完全锥形 NAT TCP 打洞，配合 `HATH_IPB_MEMBER_ID` / `HATH_IPB_PASS_HASH` 自动更新设置页端口，或 `--nat-notify-command`）、`--nat-probe`（只读网络探测）。详见 [apps/hath-rs/README.md#nat-穿透](apps/hath-rs/README.md#nat-穿透)。

Docker 部署（镜像 `ghcr.io/ngnlayy/hath-rs`，容器用户 uid 1000，须留足 `--stop-timeout 60`）：

```bash
docker run --detach --name hath --stop-timeout 60 \
    --env HATH_CLIENT_ID=<客户端 ID> --env HATH_CLIENT_KEY=<客户端密钥> \
    --volume /srv/hath:/hath --publish <端口>:<端口> \
    ghcr.io/ngnlayy/hath-rs:latest
```

- 启用 `--enable-h3` 须同时发布 UDP 端口（`--publish <端口>:<端口>/udp`）；`--nat-forward` 与 `--nat-punch` 需 `--network host`。
- 本地源码构建镜像：`docker build --tag hath-rs .`（仅原生支持 `x86_64` / `aarch64`）。Compose 见 [ops/compose/examples/minimal.yml](ops/compose/examples/minimal.yml)。

## 工作区结构

| 路径 | 职责 |
| --- | --- |
| [crates/hath-protocol](crates/hath-protocol/README.md) | 无 I/O 协议核心：文件标识、签名、设置、请求路由、RPC 解析与官方对照测试 |
| [apps/hath-rs](apps/hath-rs/README.md) | 客户端主程序与运行时模块（`bootstrap`、`cache`、`fetch`、`gallery`、`http`、`logging`、`metrics`、`nat`、`resolve`、`rpc`、`site`、`throttle`、`upkeep`） |
| [apps/hath-train](apps/hath-train/README.md) | 发布构建的本机回环 PGO 训练负载（不进发行镜像） |
| `ops/`、`Dockerfile`、`.github/workflows/` | 运维文档与示例、多阶段镜像定义、CI 与发布工作流 |
| `mise.toml`、`rust-toolchain.toml`、`.cargo/config.toml` | 工具链固定（1.100.1）、任务入口与交叉编译配置 |

## 常用任务与开发约定

```bash
mise tasks                         # 列出全部任务
mise run verify                    # rust-version → fmt → clippy (-D warnings) → rustdoc → test
mise run test                      # 仅跑工作区测试
mise run build                     # 原生静态 PGO 发布构建（中间产物在 target/pgo）
mise run cross <目标三元组>        # 交叉编译（armv7-unknown-linux-gnueabihf / riscv64gc-unknown-linux-gnu，无 PGO）
mise run cross-test <目标三元组>   # 交叉编译测试并经 QEMU 运行
cargo run --locked -p hath-rs -- --help
```

- 提交前须通过 `mise run verify`。`Cargo.toml` 全局启用 `unwrap_used = "deny"` / `expect_used = "deny"`（仅测试豁免）、`unused_must_use = "deny"`，Clippy 与 rustdoc 警告均视为失败。
- 注释使用中文，用户可见日志与帮助使用英文；测试只连接本机回环 mock 服务。

## CI 与发布

- [.github/workflows/ci.yml](.github/workflows/ci.yml)：在 `master` 推送与 PR 上运行 `verify`（`x86_64`/`aarch64`）、`cross-test`（`armv7`/`riscv64`）、四架构构建（[build.yml](.github/workflows/build.yml)）、预编译镜像验证（[image.yml](.github/workflows/image.yml)）与源码 `docker build`。
- [.github/workflows/release.yml](.github/workflows/release.yml)：推送与 `Cargo.toml` 版本一致的 `v*` 标签（如 `git tag v0.2.0 && git push origin v0.2.0`）时发布四架构 `tar.gz`、`SHA256SUMS` 与多平台 `ghcr.io/ngnlayy/hath-rs` 镜像（含 `-` 为预发布，仅打版本标签）。首次发布需在 GitHub Package settings 将镜像设为 Public。

## 许可

本项目衍生自官方 Hentai@Home 客户端源码（Copyright 2008-2026 E-Hentai.org），以 GNU General Public License 第 3 版或更新版本（SPDX：`GPL-3.0-or-later`）发布，详见 [LICENSE](LICENSE)。
