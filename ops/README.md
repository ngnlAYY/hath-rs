# 运维

[README.md](../README.md) · [apps/hath-rs/README.md](../apps/hath-rs/README.md)

配置示例：[minimal.toml](config/examples/minimal.toml)（仅五个目录）与 [hath-rs.toml](config/examples/hath-rs.toml)（全选项）。

## Docker

镜像 `ghcr.io/ngnlayy/hath-rs`，容器用户 uid 1000（挂载宿主机目录时须允许它写入），数据在卷 `/hath`，须留足 `--stop-timeout 60`（见下）：

```bash
docker run --detach --name hath --stop-timeout 60 \
    --env HATH_CLIENT_ID=<客户端 ID> --env HATH_CLIENT_KEY=<客户端密钥> \
    --volume /srv/hath:/hath --publish <端口>:<端口> \
    ghcr.io/ngnlayy/hath-rs:latest
```

- 启用 `--enable-h3` 须同时发布 UDP 端口（`--publish <端口>:<端口>/udp`）；`--nat-forward` 与 `--nat-punch` 需 `--network host`。
- 本地源码构建镜像：`docker build --tag hath-rs .`（仅原生支持 `x86_64` / `aarch64`）。

## Compose

[docker-compose.yml](compose/examples/docker-compose.yml) 按网络场景分三个 profile，凭据写在同目录 `.env`；用法见文件头注释：

| profile | 场景 |
| --- | --- |
| `direct` | 公网直连或已手工转发端口（把 `4443` 改为设置页端口） |
| `forward` | 路由器支持 NAT-PMP/UPnP（`--nat-forward`，host 网络） |
| `punch` | 完全锥形 NAT（`--nat-punch`，host 网络；提供 `HATH_IPB_*` 可自动更新设置页端口） |

## 优雅停止与超时

收到 `SIGTERM`、`SIGINT` 或 `SIGHUP` 后依次执行：

| 步骤 | 最长 | 平常 |
| --- | --- | --- |
| 缓存清单存盘并向服务器报告下线（`client_stop`） | 10 秒 | < 1 秒 |
| 继续接受连接 | 5 秒 | 5 秒 |
| 等待处理中请求完成 | 24 秒 | 0 秒（空闲） |
| 再次保存缓存清单 | 不限时 | < 1 秒 |
| `--nat-forward` 时撤销路由器转发 | 每条 5 秒 | < 1 秒 |

合计最长约 44 秒（启用 `--enable-h3` 再多 5 秒；若恰逢转发续期则先等约 10 秒），空闲时 5–7 秒。未完成即被 `SIGKILL` 会导致日志尾部丢失、路由器转发残留。

`docker stop` 默认仅等 10 秒，需放宽到 60 秒：`docker run --stop-timeout 60 …`（或单次 `docker stop -t 60 <容器>`），Compose 里是 `stop_grace_period: 1m`。
