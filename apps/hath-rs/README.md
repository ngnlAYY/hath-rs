# hath-rs

[README.md](../../README.md) · [ops/README.md](../../ops/README.md) · [ops/config/examples/hath-rs.toml](../../ops/config/examples/hath-rs.toml) · [crates/hath-http/README.md](../../crates/hath-http/README.md) · [crates/hath-nat/README.md](../../crates/hath-nat/README.md) · [crates/hath-site/README.md](../../crates/hath-site/README.md)

客户端进程，对应官方客户端的 `HentaiAtHomeClient`、`ServerHandler` 和 `Out`。本 crate 只做装配：读命令行、配置文件和凭据，备好目录与日志，照官方客户端的顺序走完启动流程，把缓存、RPC、HTTPS 服务和画廊下载器接在一起，然后跑例行事务，直到被要求退出。协议、缓存、服务各自的规矩在对应的 crate 里。

## 选项与凭据

选项的全表以 `hath-rs --help` 为准；配置文件的写法和每个选项的说明见 [ops/config/examples/hath-rs.toml](../../ops/config/examples/hath-rs.toml)。这里只说规矩：

- 命令行沿用官方客户端的写法：`--key=value`，`--flag` 等于 `--flag=true`；选项名不分大小写，`-` 与 `_` 可以互换。`--config=FILE` 先读一份 TOML（键是去掉 `--` 的选项名），命令行上同名的压过它。hath-rust 的写法（`-p PORT`、值另起一个参数）照样认。
- 配置文件里的四个 `limit-*`（本机的连接数与上行速度限额）运行中可以改，不用重启：客户端每 5 秒把 `--config` 的文件再读一遍，照原来的命令行重新算一遍限额，变了就换上并记一条日志。命令行上给的那几项照旧压过文件，不跟着变；从文件里拿掉的一项就是不限。连接数上限只管此后来的连接，已经在的不赶；限速连正在发的响应一起管。别的选项只在启动时读，文件里它们变了只提醒一句要重启。文件读不了或者有错（包括限额同 `disable-ip-origin-check` 凑到了一起）时告警一次，限额照旧。
- 人写下的选项有一处不认识、值不合适，或者写了却不可能起作用（比如给了代理的类型却没给代理），客户端就不启动，并说明错在哪里。服务器下发的设置照官方客户端的宽松办法：读不懂的跳过。
- 凭据依次从三处找：环境变量 `HATH_CLIENT_ID` 和 `HATH_CLIENT_KEY`；`<data-dir>/client_login`（内容是 `{id}-{key}`）；有终端时询问，并存进这个文件（新建时权限 0600）。服务器不认这份凭据时，到终端另问一份再试。
- 网站的账号只在 `--nat-punch` 时用得着，给了就是让客户端自己改设置页上的端口（见 [NAT 穿透](#nat-穿透)）：环境变量 `HATH_IPB_MEMBER_ID` 和 `HATH_IPB_PASS_HASH`，值是登录 e-hentai.org 之后浏览器里 `ipb_member_id`、`ipb_pass_hash` 两个 cookie 的值。这是整个账号的凭据，所以只从环境变量读，不上命令行、不进配置文件，也不进日志。只给了一个、值不合规，或者没有 `--nat-punch`（给了也用不上），客户端不启动。

## 启动

| 步骤 | 做什么 |
| --- | --- |
| 1 | 解析选项；指定了 `--interface` 就先试这块网卡能不能用。`--nat-probe` 时把网络和网站看一遍、打印结果就退出，不登录 |
| 2 | 建好五个目录并各自占住：其中哪一个正被另一个运行着的客户端占着，就不启动。开日志文件，把能同时打开的描述符数提到硬上限 |
| 3 | 读凭据，向服务器对时（`server_stat`）；服务器要求的 build 比 181 新就不启动 |
| 4 | `--nat-punch` 时先看 e-hentai.org 够不够得着（给了网站的账号的话，看的是设置页读不读得到），够不着就不启动；然后打洞，见下面的 [NAT 穿透](#nat-穿透)。给了网站的账号的话，洞打好之后把设置页上登记的端口改成公网端口，改不成也不启动 |
| 5 | 登录（`client_login`），领到服务器下发的设置 |
| 6 | 打开缓存，读回上次存下的清单（`--rescan-cache` 时不读）。清点放在后台做，这里只数到缓存里确有文件为止，余下的每个目录照清点到它时的设置来（服务器中途新分配的 static range 不会被清掉）；要核对内容（`--verify-cache` 而没有 `--force-background-scan`）或者磁盘剩余不到 100 MiB 时，清点完才往下走。分到了 20 个以上的 static range 而缓存是空的，就不启动 |
| 7 | 向服务器取证书（PKCS#12），在登记的端口上监听，起 HTTPS 服务；这时只接受 RPC 服务器的连接。取到的证书已经过期（多半是系统时间不对）就不启动 |
| 8 | `--nat-forward` 时请路由器转发端口 |
| 9 | 向服务器报告启动完成（`client_start`）：它回连测试，通过了才把客户端登记进网络。此后对所有人开放，转入正常运行 |

哪一步不成，客户端说明缘故、歇 5 秒，以退出码 1 退出：守着它的 docker、systemd 多半立刻把它再拉起来，而接连启动失败几次，服务器会把这个客户端关在门外 15 分钟。启动阶段收到退出信号就直接退出（退出码 0），路由器上已经有的转发先撤掉。回连测试没通过（`FAIL_CONNECT_TEST`）时不退出：监听留着，可以边改转发边看日志，直到被要求退出。

## NAT 穿透

实现在 [crates/hath-nat/README.md](../../crates/hath-nat/README.md)，这里是它在启动流程里的用法。

| 选项 | 用在哪里 | 做什么 |
| --- | --- | --- |
| `--nat-forward` | 路由器自己有公网地址 | 起了监听之后，请路由器把登记的端口转给本机（NAT-PMP，不成再用 UPnP），运行期间一直续着，退出时撤掉；答 HTTP/3 的话 UDP 端口也转。做不成只告警、后台接着试：端口也可能是用户自己在路由器上转好的 |
| `--nat-punch` | 完全锥形的 NAT（NAT1）、转发不了端口，比如运营商的 NAT | 登录之前打洞，客户端就在打出来的洞上监听。公网端口由 NAT 挑，所以打洞之前先看 e-hentai.org 够不够得着，打洞之后要等 H@H 设置页上登记的端口与它对上才往下走 |
| 两个都给 | 自家路由器外面还隔着运营商的 NAT | 洞打在外面那一层上，转发让自家的路由器放行从洞里进来的连接 |
| `--nat-probe` | 不知道该用哪一个 | 只看不改：问路由器肯不肯转发、外面的地址是什么，问两台 STUN 服务器看到的地址，说出上面哪个选项用得上；再照打洞之前的办法看一眼 e-hentai.org 够不够得着（不带 cookie，有 `--proxy` 就经它），说出 `--nat-punch` 会不会被它拦下。然后退出 |

打洞之前，客户端先看 e-hentai.org 够不够得着：公网端口得登记到那上面的设置页里，网站够不着的话洞打了也白打，客户端说明缘故退出，这时洞还没打、也没登录，什么都没动。没给网站的账号时，是不带 cookie 向网站要一下 H@H 的那一页（`/hentaiathome.php`）：网站答了就算，它让去登录页也算；没连上，或者答的是出了错（4xx、5xx），才是够不着。给了账号时看的是设置页读不读得到，见下。有 `--proxy` 就经它访问网站，代理连不上时直接去。

公网端口怎么登记到设置页上，有三条路：

- **客户端自己改**：环境变量里给了网站的账号（`HATH_IPB_MEMBER_ID`、`HATH_IPB_PASS_HASH`）时。打洞之前的那一看换成读一遍设置页，读不到（网站连不上、不认这两个 cookie、页面上没有这个客户端的表单）就说明缘故退出。洞打好之后、登录之前再读一遍：端口已经对了就不动；不对就把整张表单原样交回去，只换端口，再读一遍确认。端口那一栏锁着（上一回没有好好退出，服务器还当客户端在线）时，先向服务器报一次下线（`client_stop`），隔 15 秒再试；总共试 4 回，还是不成就退出。实现和它的依据见 [crates/hath-site/README.md](../../crates/hath-site/README.md)：写它时没有见过真实的设置页，认不准的表单它不提交。
- **脚本改**：`--nat-notify-command=PATH`，洞打好之后执行 `PATH <公网 IP> <公网端口>` 并等它结束。
- **人改**：见下。

登录之后端口还是对不上时，客户端把该登记的端口醒目地打出来，然后等着。在设置页上改好端口，发 `SIGUSR1` 让它接着走（`kill -USR1 <pid>` 或 `docker kill --signal=USR1 <容器>`）；不要重启，重启后 NAT 可能另挑一个端口。运行中映射变了，或者守着它的任务没了，客户端就收尾退出：新的地址要重新启动才登记得上。`--enable-h3` 与 `--nat-punch` 同用时不起作用（只告警）：洞里只进得来 TCP。

## 正常运行

登记进网络之后，下面这些事并行着做（[apps/hath-rs/src/upkeep/mod.rs](src/upkeep/mod.rs)）。标了“可致退出”的出了没法继续的错，客户端就收尾，以退出码 1 退出。

| 事务 | 间隔 | 说明 |
| --- | --- | --- |
| 向服务器报到（`still_alive`） | 110 秒 | 可致退出：服务器说网络配置不对（`TERM_BAD_NETWORK`），或者那边已经没有这个客户端的会话（`FAIL_NOT_LOGGED_IN`）。别的失败只告警，下回再报 |
| 看时钟和证书 | 300 秒 | 时钟与服务器差一天以上就提醒。证书一天之内到期就向服务器换一张；换完还是过期的，可致退出 |
| 看磁盘 | 300 秒 | 可致退出：剩余空间低于要留的量（设置里的值，至少 100 MiB）。`--skip-free-space-check` 时不看 |
| 淘汰缓存 | 由缓存自己定 | 上限是服务器给的缓存大小；磁盘放不下那么多时，取磁盘放得下的大小。要退出时删完手上这个文件就停 |
| 清空最近访问表的下一段 | 10 秒 | 见 [crates/hath-cache/README.md](../../crates/hath-cache/README.md) |
| 缓存清单存盘 | 60 秒 | 退出时开头存一次，等在处理的请求做完之后再存一次 |
| 清理黑名单里的文件 | 6 小时 | 每次回看 12 小时；启动完成时先回看 3 天 |
| 原谅失败过的 RPC 服务器 | 4 小时 | 见 [crates/hath-rpc/README.md](../../crates/hath-rpc/README.md) |
| 跟着设置开关日志文件 | 10 秒 | 服务器随时可以改 `disable_logging` |
| 跟着配置文件改本机限额 | 5 秒 | 给了 `--config` 才做：文件里的 `limit-*` 变了就换上，见 [选项与凭据](#选项与凭据) |
| 下载画廊 | 服务器叫一次做一次 | 见 [crates/hath-gallery/README.md](../../crates/hath-gallery/README.md) |

此外，后台的缓存清点崩溃、清点完发现磁盘放不下缓存、接受连接的任务没了，也都让客户端收尾退出。主流程里的 panic 接得住：照样向服务器道别、把手上的事收尾。

## 信号与退出

| 信号 | 含义 |
| --- | --- |
| `SIGTERM`、`SIGINT` | 要求退出 |
| `SIGHUP` | 要求退出；启动时它已经被设成不理会的话（`nohup`），照旧不理会 |
| `SIGUSR1` | “设置页上的端口改好了，可以接着走”。没有人等它的时候来了就白来，不会杀掉进程 |

收尾的步骤和各步的时限见 [ops/README.md](../../ops/README.md)。收尾途中再来一个退出信号就不等了，立刻退出。被要求退出的退出码是 0；因为出错而退出的是 1。

## 磁盘上的东西

| 位置 | 内容 |
| --- | --- |
| `<data-dir>/client_login` | 凭据，与官方客户端的同一个文件 |
| `<data-dir>/hath-rs_cache_state` | 缓存的清单；有它，下次启动不必把每个文件再看一遍 |
| `<cache-dir>` | 缓存的文件，布局见 [crates/hath-cache/README.md](../../crates/hath-cache/README.md) |
| `<temp-dir>` | 正在从上游取的文件（`proxyfile_` 开头）；与缓存放在同一个文件系统上，收进缓存时只用改名 |
| `<download-dir>` | 下载的画廊，一个画廊一个目录 |
| `<log-dir>/log_out`、`log_err` | 日志：`log_out` 写满 100000 条、`log_err` 写满 10000 条就换新的，原来的改名为 `.old`；上一次运行留下的也改名为 `.old`。`log_out` 里的调试信息只记这个程序自己的，依赖的库的从 INFO 记起。写出去在一个专门的线程上做，正常退出和出了岔子（panic）时都等它写完；被 SIGKILL 的话，排着还没写出去的那几条就没了 |

启动时会删掉官方客户端留在数据目录里的 `pcache_info`、`pcache_ages`、`pcache_lru`，以及临时目录里上次运行留下的 `proxyfile_` 文件。缓存目录里的东西比分配到的 static range 还多时，先告警并等 30 秒给用户反悔，然后才清点（清点会删掉不该留的文件）。

## 源码结构

| 路径 | 内容 |
| --- | --- |
| `src/main.rs` | 进程入口：`--help`、`--version`，起 tokio 的 runtime |
| `src/bootstrap/mod.rs` | 启动流程、正常运行的装配、收尾 |
| `src/bootstrap/cli.rs`、`config.rs`、`help.rs` | 命令行、TOML 配置文件、`--help` 打印的那一页 |
| `src/bootstrap/login.rs` | 凭据的来源 |
| `src/bootstrap/handshake.rs` | 对时、登录、报告启动完成 |
| `src/bootstrap/storage.rs` | 目录、上次运行的残留、缓存的清点、放不放得下的检查 |
| `src/bootstrap/listener.rs` | 监听；答 HTTP/3 时同号的 UDP 端口，收发缓冲放大到 7 MiB（系统的上限比它小时放到上限，并说一声怎么放宽） |
| `src/bootstrap/nat.rs` | NAT 穿透在启动流程里的那一段，以及 `--nat-probe` |
| `src/bootstrap/site.rs` | 网站的账号从哪里来；打洞之前看网站够不够得着；打洞前后读、改设置页上的端口 |
| `src/bootstrap/limits.rs` | 运行中跟着配置文件改本机限额 |
| `src/bootstrap/descriptors.rs`、`signals.rs`、`survive.rs` | 描述符上限、信号、接住 panic |
| `src/logging/mod.rs` | 控制台与日志文件 |
| `src/logging/scribe.rs` | 写日志的线程：处理连接的线程只管格式化，不陪着等磁盘、等控制台那头的管道 |
| `src/upkeep/mod.rs` | 正常运行阶段的例行事务 |

新添一个选项要动三处：`cli.rs`（解析）、`help.rs`（帮助）、[ops/config/examples/hath-rs.toml](../../ops/config/examples/hath-rs.toml)（示例）。后两处由 `cli.rs` 里的测试对着：帮助里列出的每个选项，示例里都要有，而且示例里的每个选项都读得懂。
