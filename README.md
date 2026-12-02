# hath-rs

[Hentai@Home](https://e-hentai.org/hentaiathome.php) 客户端的 Rust 重写：一个命令行程序，把分配给它的那部分图片缓存在本机，经 HTTPS 发给来访的浏览者，并把用户在网站上排进队列的画廊下载到本地。协议行为以官方 Java 客户端 1.6.6（Build 181）为准，向服务器报的也是这一版。

- **形态**：一个可执行文件 `hath-rs`，没有图形界面；另有 Docker 镜像（[Dockerfile](Dockerfile)）。每发布一版，x86_64、aarch64、armv7、riscv64 四种 CPU 的程序附在 [Releases](https://github.com/ngnlAYY/hath-rs/releases) 上，镜像推到 `ghcr.io/ngnlayy/hath-rs`。
- **兼容**：命令行沿用官方客户端的写法（`--key=value`），为 hath-rust 写的命令行原样可用；缓存目录的布局、`client_login` 文件和日志文件的名字都与官方客户端相同。
- **官方客户端之外**：条件请求与范围请求、HTTP/3（实验性）、后量子密钥交换 X25519MLKEM768 与证书压缩、给 Prometheus 的 `/metrics`、不靠中转服务器的 NAT 穿透（打洞、NAT-PMP、UPnP；打洞之后可以自己把 H@H 设置页上的端口改过来）、本机自己定的连接数与上行限制、TOML 配置文件、绑定网卡与 DSCP 标记。
- **平台**：Linux x86_64、aarch64、armv7、riscv64。x86_64 和 aarch64 在 CI 的那种机器上检查、按剖面优化地构建；armv7 和 riscv64 交叉编译，不按剖面优化，测试经 QEMU 跑。只走 IPv4。

## 从哪里开始

| 我想… | 阅读 |
| --- | --- |
| 把客户端跑起来 | 下面的[运行](#运行)；选项的全表是 `hath-rs --help` |
| 写配置文件 | 最简单的 [ops/config/examples/minimal.toml](ops/config/examples/minimal.toml)，全部选项 [ops/config/examples/hath-rs.toml](ops/config/examples/hath-rs.toml) |
| 用 Docker 部署，停止客户端 | 下面的[运行](#运行)、[ops/README.md](ops/README.md) |
| 在 NAT 后面运行 | [apps/hath-rs/README.md#nat-穿透](apps/hath-rs/README.md#nat-穿透)、[crates/hath-nat/README.md](crates/hath-nat/README.md)、[crates/hath-site/README.md](crates/hath-site/README.md) |
| 了解启动流程、信号和磁盘上的文件 | [apps/hath-rs/README.md](apps/hath-rs/README.md) |
| 了解某一块怎么实现 | 下面[仓库结构](#仓库结构)里各 crate 的 README |
| 改代码 | 下面的[常用命令](#常用命令)与[开发约定](#开发约定) |

## 程序

| 程序 | 职责 | 监听 |
| --- | --- | --- |
| [apps/hath-rs/README.md](apps/hath-rs/README.md) | 客户端本身 | TCP：H@H 设置页上登记的端口（`--port` 可另指）；`--enable-h3` 时再加同号的 UDP |
| [apps/hath-train/README.md](apps/hath-train/README.md) | 发布构建的训练负载：只在 `mise run build` 里用，不进镜像 | 只在本机回环上 |

## 运行

构建好的程序在 [Releases](https://github.com/ngnlAYY/hath-rs/releases) 上：`hath-rs-<版本号>-<目标三元组>.tar.gz` 解开就是 `hath-rs`，各个包的 SHA-256 在 `SHA256SUMS` 里。自己构建的话，工具链和命令入口由 [mise](https://mise.jdx.dev) 管：

```bash
mise trust && mise install                        # 首次：信任本仓库的 mise.toml，按 mise.lock 安装 Rust 工具链
mise run build                                    # 发布构建，产物在下一行的路径上（aarch64 上是 target/aarch64-unknown-linux-gnu/…）
target/x86_64-unknown-linux-gnu/release/hath-rs   # 头一回在终端里运行会询问客户端 ID 和密钥，并存进 data/client_login
```

客户端 ID 和密钥也可以经环境变量 `HATH_CLIENT_ID`、`HATH_CLIENT_KEY` 给；没有终端时（容器、systemd）只能这样给，或者事先放好 `client_login`。用 `--nat-punch` 而想让客户端自己把 H@H 设置页上的端口改过来，再经 `HATH_IPB_MEMBER_ID`、`HATH_IPB_PASS_HASH` 给网站账号的两个 cookie，见 [apps/hath-rs/README.md#nat-穿透](apps/hath-rs/README.md#nat-穿透)。五个目录（`data`、`cache`、`tmp`、`download`、`log`）默认都相对于启动时的工作目录。

这样构建出来的程序是静态链接的，glibc 也在里面：单独拿到同一种 CPU 的别的 Linux 上就能用，不看那里是哪一版 glibc。构建的是构建机这一种 CPU 的程序：发布构建要在构建机上把程序练一遍，所以不交叉编译。构建的机器上要有 glibc 的静态库（Debian、Ubuntu 的 `libc6-dev` 里就有，Fedora 那一系要另装 `glibc-static`）；glibc 出了修复，要重新构建才用得上。域名只照 `/etc/hosts` 和 `/etc/resolv.conf` 解析，不看 `/etc/nsswitch.conf`，见 [crates/hath-resolve/README.md](crates/hath-resolve/README.md)。部署首选镜像：

```bash
docker run --detach --name hath --stop-timeout 60 \
    --env HATH_CLIENT_ID=<客户端 ID> --env HATH_CLIENT_KEY=<客户端密钥> \
    --volume /srv/hath:/hath --publish <端口>:<端口> \
    ghcr.io/ngnlayy/hath-rs:latest
```

- 镜像有 x86_64、aarch64、armv7、riscv64 四种，拉下来的是本机这一种，里面的程序同 Releases 上的是同一个。标签是版本号（`0.2.0`）、主.次（`0.2`）和 `latest`；预发布的版本只有版本号这一个标签。要自己构建就 `docker build --tag hath-rs .`，再把上面的镜像名换成 `hath-rs`：只在 x86_64 和 aarch64 上行，构建阶段要在那种 CPU 上把程序练一遍，mise 的镜像也只有这两种。
- 用 Compose 的话，最简单的写法见 [ops/compose/examples/minimal.yml](ops/compose/examples/minimal.yml)。

- 五个目录都在卷 `/hath` 里；容器里的进程是 uid 1000 的用户 `hath`，挂进来的目录要让它能写。
- `--stop-timeout 60` 不能省：客户端停下来要收尾，各步的时限见 [ops/README.md](ops/README.md)。
- 镜像的入口就是 `hath-rs`，选项接在镜像名后面。`--enable-h3` 还要发布同号的 UDP 端口（`--publish <端口>:<端口>/udp`）；`--nat-forward` 要 `--network host`。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `apps/` | 两个可执行程序 |
| `crates/` | 十一个库 crate，见下表 |
| `ops/` | 运维说明与配置示例 |
| `Dockerfile`、`.dockerignore` | 镜像：构建阶段执行 `mise run build`，运行阶段只有程序本身 |
| `.github/workflows/` | CI（`ci.yml`）、发布（`release.yml`），两者共用的发布构建（`build.yml`）和镜像（`image.yml`） |
| `mise.toml`、`mise.lock` | 工具版本与命令入口 |
| `.cargo/config.toml` | 交叉编译用的链接器，和在本机运行别的 CPU 的程序要经过的 QEMU |
| `rust-toolchain.toml` | 固定工具链（1.100.1）；`Cargo.toml` 的 `rust-version` 与它相同 |
| `rustfmt.toml` | 格式 |

| crate | 职责 | 依赖的内部 crate |
| --- | --- | --- |
| [crates/hath-protocol/README.md](crates/hath-protocol/README.md) | 协议里不涉及 I/O 的部分：文件标识、签名、设置、入站请求和 RPC 答复的解析 | — |
| [crates/hath-throttle/README.md](crates/hath-throttle/README.md) | 限速：几路传输共用的一个漏桶 | — |
| [crates/hath-metrics/README.md](crates/hath-metrics/README.md) | 运行中的各种读数，按 OpenMetrics 的格式给出去 | — |
| [crates/hath-resolve/README.md](crates/hath-resolve/README.md) | 把主机名解析成 IPv4 地址：照 `/etc/hosts` 和 `/etc/resolv.conf`，不经 C 库 | — |
| [crates/hath-nat/README.md](crates/hath-nat/README.md) | 不靠中转服务器，让 NAT 后面的机器接受公网连进来的连接：打洞、NAT-PMP、UPnP | `hath-resolve` |
| [crates/hath-fetch/README.md](crates/hath-fetch/README.md) | 向外发起的 HTTP 请求 | `hath-protocol`、`hath-resolve` |
| [crates/hath-cache/README.md](crates/hath-cache/README.md) | 磁盘上的文件缓存 | `hath-protocol` |
| [crates/hath-rpc/README.md](crates/hath-rpc/README.md) | 与 H@H 服务器之间的 RPC | `hath-fetch`、`hath-protocol` |
| [crates/hath-site/README.md](crates/hath-site/README.md) | E-Hentai 网站上本客户端的 H@H 设置页：读出上面登记的端口，把它改成另一个；看网站够不够得着 | `hath-fetch` |
| [crates/hath-gallery/README.md](crates/hath-gallery/README.md) | 画廊下载器 | `hath-fetch`、`hath-metrics`、`hath-protocol`、`hath-rpc`、`hath-throttle` |
| [crates/hath-http/README.md](crates/hath-http/README.md) | 对外提供文件的 HTTPS 服务 | `hath-cache`、`hath-fetch`、`hath-metrics`、`hath-protocol`、`hath-rpc`、`hath-throttle` |

依赖只朝一个方向：`apps/` 装配 `crates/`，库之间没有环。

## 常用命令

```bash
mise trust && mise install        # 首次：信任本仓库的 mise.toml，按 mise.lock 安装工具链
mise tasks                        # 列出全部命令入口
mise run verify                   # 提交前的完整检查：工具链版本 → 格式 → Clippy → rustdoc → 测试
mise run test                     # 只跑工作区的测试
mise run build                    # 发布构建，产物是 target/<本机的目标三元组>/release/hath-rs
mise run cross <目标三元组>        # 交叉编译到别的 CPU（armv7、riscv64），不按剖面优化
mise run cross-test <目标三元组>   # 工作区的测试交叉编译过去，经 QEMU 在本机运行
cargo run --locked -p hath-rs -- --help   # 调试构建，直接运行
```

发布构建是按剖面优化的（PGO）：先构建一个插了桩的 `hath-rs`，拿 [apps/hath-train/README.md](apps/hath-train/README.md) 练它一遍，再照它记下的剖面构建真正的产物。全新的构建因此要两倍半还多的时间，中间的产物都在 `target/pgo` 里。构建命令只写在 `mise.toml` 的 `build` 任务里，Dockerfile 和 CI 执行的都是它。练程序要在构建机上运行它，所以只能构建构建机这一种 CPU 的；找不到那种 CPU 的构建机时（GitHub 上没有 armv7、riscv64 的机器）就交叉编译，不按剖面优化，要装的交叉编译器和 QEMU 见 `mise.toml` 的 `cross` 任务，链接器写在 `.cargo/config.toml`。

## 开发约定

- `mise run verify` 通过才提交。工作区的 lint 写在 `Cargo.toml` 的 `[workspace.lints]` 里，各 crate 不放宽：没用到的依赖、被丢掉的 `Result`、生产代码里的 `unwrap`/`expect`、`dbg!` 和 `todo!` 都是错误（测试里可以 `unwrap`）；Clippy 和 rustdoc 的警告一律当失败。
- 源码布局：`src/` 根下只有 `lib.rs` 或 `main.rs`，其余按职责分目录、以 `mod.rs` 为入口；每个源文件第一行是 `//!` 写的职责说明；一个文件里的生产代码不超过 600 行，`mod.rs` 不超过 500 行。
- 注释用中文；日志和帮助文本是给用户看的，用英文。
- 必须与官方客户端逐字节一致的那些（文件标识、签名、设置、请求的去向）由 [crates/hath-protocol/README.md](crates/hath-protocol/README.md) 的对照测试守着。
- 测试只同本机回环上的假服务器、假路由器、假 STUN 服务器、假网站说话：不连真实的 H@H 服务器和网站，不动真实的路由器。

## CI 与发布

[.github/workflows/ci.yml](.github/workflows/ci.yml) 在每次推送到 `master` 和每个合并请求上检查：

- `mise run verify`，x86_64 和 aarch64 的机器上各一遍；
- `mise run cross-test`：测试交叉编译到 armv7 和 riscv64，经 QEMU 跑；
- 四种 CPU 的发布构建，再起一下产物（`--version`），打好的包留作这一次运行的制品（[.github/workflows/build.yml](.github/workflows/build.yml)，发布时也用它）；
- 用这些包做四种 CPU 的镜像，在里面起一下程序（[.github/workflows/image.yml](.github/workflows/image.yml)，发布时也用它，只是不推）；
- `docker build .`：从源码构建镜像，x86_64 和 aarch64 的机器上各一遍。

这些只检查，不发布。

推送 `v` 加上 `Cargo.toml` 里版本号的标签，[.github/workflows/release.yml](.github/workflows/release.yml) 就发布这一版：

```bash
git tag v0.2.0 && git push origin v0.2.0   # 先把 Cargo.toml 的 version 改成 0.2.0 并提交
```

- 标签同版本号对不上，什么都不发布。
- 四种 CPU 的程序（x86_64 和 aarch64 各在自己的机器上按剖面优化地构建，armv7 和 riscv64 交叉编译）打成 `hath-rs-<版本号>-<目标三元组>.tar.gz`，连同 `SHA256SUMS` 附在这一版的 GitHub Release 上，说明由 GitHub 照上一版以来的提交生成。
- 用这四个程序做四种 CPU 的镜像，合成一个推到 `ghcr.io/ngnlayy/hath-rs`：镜像里的程序就是 Release 上的那一个，不再构建一遍。
- 标签里带 `-` 的（`v0.2.0-rc.1`）是预发布：Release 标成预发布，镜像只打版本号这一个标签，不动 `主.次` 和 `latest`。
- 头一回发布之后，到 GitHub 上这个镜像的 Package settings 里把它改成公开（Change visibility → Public）：GitHub 新建的镜像默认是私有的，也没有 API 能改。还是私有的话，发布的那次运行会留一条警告。
- 哪一步失败了，在 GitHub 上重跑那次运行就是：推镜像、合成镜像都可以重来，Release 已经建好了的话只换上这一回的附件。

命令都不写在工作流里：各项任务在 `mise.toml`，镜像怎么构建在 `Dockerfile`。

## 许可

本项目由官方 Hentai@Home 客户端的源码衍生（Copyright 2008-2026 E-Hentai.org），与它一样以 GNU General Public License 第 3 版或更新的版本（SPDX：`GPL-3.0-or-later`）发布，全文见 [LICENSE](LICENSE)。
