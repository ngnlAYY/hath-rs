# 运维

全选项的配置示例见 [hath-rs.toml](config/examples/hath-rs.toml)。

## Docker

镜像 `ghcr.io/ngnlayy/hath-rs`，容器用户 uid 1000（挂载宿主机目录时须允许它写入），数据在卷 `/hath`：

```bash
docker run --detach --name hath --stop-timeout 60 \
    --env HATH_CLIENT_ID=<客户端 ID> --env HATH_CLIENT_KEY=<客户端密钥> \
    --volume /srv/hath:/hath --publish <端口>:<端口> \
    ghcr.io/ngnlayy/hath-rs:latest
```

- 启用 `--enable-h3` 须同时发布 UDP 端口（`--publish <端口>:<端口>/udp`）；`--nat-forward` 与 `--nat-punch` 需 `--network host`。
- 同机几个客户端共用缓存：把同一个宿主机目录挂进每个容器（如 `--volume /srv/hath/shared:/shared`），各自带 `--shared-cache --cache-dir=/shared/cache --temp-dir=/shared/tmp/<各不相同>`，其余目录各用各的卷。临时目录放在同一个挂载里，文件收进缓存时才只用改名。规矩见 [共用缓存目录](../apps/hath-rs/README.md#共用缓存目录)。
- 本地源码构建镜像：`docker build --tag hath-rs .`（仅原生支持 `x86_64` / `aarch64`）。
- Compose：[docker-compose.yml](compose/examples/docker-compose.yml) 按网络场景分 `direct`（公网直连或已手工转发端口）、`forward`（路由器支持 NAT-PMP/UPnP）、`punch`（完全锥形 NAT 打洞）三个 profile，凭据写在同目录 `.env`，用法见文件头注释。

## 优雅停止与超时

收到 `SIGTERM`、`SIGINT` 或 `SIGHUP` 后依次执行：

| 步骤 | 最长 | 平常 |
| --- | --- | --- |
| 缓存清单存盘并向服务器报告下线（`client_stop`） | 10 秒 | < 1 秒 |
| 继续接受连接 | 5 秒 | 5 秒 |
| 等待处理中请求完成 | 24 秒 | 0 秒（空闲） |
| 再次保存缓存清单 | 不限时 | < 1 秒 |
| `--nat-forward` 时撤销路由器转发（TCP、UDP 两条同时撤） | 10 秒 | < 1 秒 |

合计最长约 49 秒，空闲时 5–7 秒。收尾途中再收到一次信号就不等了：只再留 2 秒撤销路由器转发。未完成即被 `SIGKILL` 会导致日志尾部丢失、路由器转发残留。`docker stop` 默认仅等 10 秒，所以上面的 `docker run` 带了 `--stop-timeout 60`（单次可用 `docker stop -t 60 <容器>`），Compose 里是 `stop_grace_period: 1m`。
