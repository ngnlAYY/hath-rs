# 运维

[README.md](../README.md) · [apps/hath-rs/README.md](../apps/hath-rs/README.md)

配置的示例见 [ops/config/examples/minimal.toml](config/examples/minimal.toml)（最简单的：只定五个目录）和 [ops/config/examples/hath-rs.toml](config/examples/hath-rs.toml)（全部选项）。最简单的 Compose
部署见 [ops/compose/examples/minimal.yml](compose/examples/minimal.yml)：一个服务，直接发布端口。

## 停止客户端要给够时间

收到 SIGTERM、SIGINT 或 SIGHUP，客户端依次做完下面几件事才退出：

| 步骤 | 最长 | 平常 |
| --- | --- | --- |
| 把缓存清单存盘，然后告诉服务器要下线（`client_stop`） | 等服务器答复 10 秒 | 不到 1 秒 |
| 继续接受连接：服务器还会有一小会儿把请求派过来 | 5 秒 | 5 秒 |
| 不再接受新连接，等已经在处理的请求做完 | 24 秒 | 没有请求在处理时不等 |
| 把缓存清单再存一次：上面这段时间里收进、删掉的文件也记上 | 不设时限 | 不到 1 秒 |
| 启用了 `--nat-forward` 时，请路由器撤掉端口转发 | 每条转发 5 秒 | 不到 1 秒 |

合计最长 44 秒左右；没有请求在处理时 5 到 7 秒。开了 HTTP/3（`--enable-h3`）的话转发有 TCP、UDP
两条，一条撤完再撤一条，最长再多 5 秒。路由器不答复、又正赶上给转发续期的话，还要先等这一回续期
收场，最长 10 秒左右。

没做完就被 SIGKILL 的话，缓存清单不会丢（它是头一件事），但是日志里最后几条可能没写出去，正在发的
文件断在半路，路由器上的转发也没有人去撤：有租期的要等它自己过期（要的租期是 3 分钟），只肯做不过期
映射的路由器会一直留着。

Docker 默认等不了这么久：`docker stop` 发出 SIGTERM 之后只等 10 秒，到时还没退出就发 SIGKILL。
Dockerfile 里没有能设这个时限的指令，要在运行容器的地方放宽到 60 秒：

- `docker run --stop-timeout 60 …`：此后 `docker stop` 和 `docker restart` 都照它来；
- 或者只在停的那一回：`docker stop -t 60 <容器>`；
- Compose 里给服务写 `stop_grace_period: 1m`。
