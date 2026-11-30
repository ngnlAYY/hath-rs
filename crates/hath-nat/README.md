# hath-nat

[README.md](../../README.md) · [apps/hath-rs/README.md#nat-穿透](../../apps/hath-rs/README.md#nat-穿透)

不靠中转服务器，让 NAT 后面的机器接受从公网连进来的 TCP 连接。两样办法，可以合着用：

- **打洞**（`Hole`），对付完全锥形的 NAT（NAT1）。做法与 Natter 相同：在同一个本地端口上既监听又向外连。向外的那条连接让 NAT 建立映射，完全锥形的 NAT 会把发到映射地址的连接不问来源地转进来；那条连接活着，映射就一直在。映射出来的公网地址向 STUN 服务器打听。
- **请路由器转发端口**（`Forward`），用 NAT-PMP 或者 UPnP。路由器自己有公网地址时，单靠它就够了；路由器外面还隔着运营商的 NAT 时，洞打在外面那一层上，转发让自家的路由器放行从洞里进来的连接。

本 crate 不知道 H@H 的任何事：内部只依赖 `hath-resolve`（把服务器的名字解析成地址），此外只用 tokio。NAT-PMP、UPnP、STUN 都只实现了用得到的那一点，只走 IPv4。选项怎样接到这里、启动时什么时候打洞和转发，见 [apps/hath-rs/README.md#nat-穿透](../../apps/hath-rs/README.md#nat-穿透)。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Hole::punch(HoleConfig)` | 打洞。返回的监听套接字收得到发往公网地址的连接；`Hole` 在，守着映射的后台任务就在 |
| `Hole::public_addr()`、`local_port()` | 现在的公网地址；监听所在的本地端口 |
| `Hole::moved(known)` | 等到公网地址不再是 `known`，返回新的地址；`None` 是守着映射的任务没了 |
| `PunchError` | 洞没打成的原因：本地端口用不了、连不上维持映射的服务器、没有一台 STUN 服务器答复、只有一台答复（映射变不变看不出来）、两台 STUN 服务器看到的地址不一样（NAT 给不同的目的地分配不同的映射，洞打不了） |
| `Forward::open(ForwardConfig)` | 请路由器把 WAN 口上的一个端口转给本机的同一个端口（`Protocol::Tcp` 或 `Udp`）。返回 `Forward` 和这一回的结果：做不成也照样有 `Forward`，后台每到该续租的时候再试 |
| `Forward::close()` | 撤销转发，等路由器答复了才返回；直接丢掉 `Forward` 的话，由后台任务去撤 |
| `survey(&ForwardConfig, &HoleConfig)` | 把这台机器的网络看一遍，得到 `Survey`：打印出来就是给人看的那份结果，连同哪条路走得通。只看不改，不建映射，不动路由器上的任何东西 |

## 打洞

- 维持映射的是一条 HTTP keep-alive 连接：隔 `keepalive_interval`（默认 15 秒）发一个 HEAD 请求，断了就重连。默认连 `www.baidu.com` 的 80 端口。
- 公网地址经 TCP 向 STUN 服务器（RFC 5389）打听，默认用内置的 11 台，取自 Natter 的默认列表。
- 打洞时要有两台不同的服务器答复、看到的地址一样才算打成：只有一台答复的话，换一个目的地映射变不变看不出来，照样不往下走。
- 每发 20 次 keep-alive 请求复查一次公网地址。看到地址变了，要换一台服务器再问一次，两台都这么说才算数：单独一台答错了，不该让客户端下线。复查最多做到下一次 keep-alive 请求该发的时候，问不完就先放下、下一回接着问：守住映射的是那些请求，不能让它们等着服务器一台一台地超时。
- NAT 放不放陌生的地址进来，从本机这一头看不出来；`survey` 只能说“去哪里都是同一个映射”，真正的验证是外面有人连得进来。

## 转发

- 先用 NAT-PMP（RFC 6886）问默认网关，不成再用 UPnP 在局域网里找路由器。找路由器的搜索发给局域网里所有的设备，另外单独给默认网关发一份：多播出不去的时候，路由器照样收得到。
- 每次要的租期是续租间隔的三倍（默认 60 秒续一次，租期 3 分钟）：错过一两次也不至于断，客户端要是被杀掉了，转发也留不了多久。路由器给的租期更短的话，赶在它过半的时候续。
- 续不上就从头再找一遍路由器。

## 模块地图

| 路径 | 内容 |
| --- | --- |
| `src/hole/` | 打洞，并且守住它 |
| `src/keepalive/`、`src/stun/`、`src/shared_port/` | 维持映射的那条连接；STUN 的 Binding Request；共用同一个本地端口的套接字 |
| `src/forward/` | 转发与续租：两种协议挨个试 |
| `src/natpmp/`、`src/upnp/`、`src/gateway/` | NAT-PMP；UPnP（搜索、设备描述，以及够跟路由器说话的那一点 HTTP 和 XML）；默认网关的地址 |
| `src/origin/` | 套接字在本机的这一头：从哪个地址出门，拴在哪块网卡上 |
| `src/survey/` | 只看不改的探测 |

## 测试

`tests/forward.rs`、`tests/hole.rs`、`tests/survey.rs` 都在回环上演：假的 NAT-PMP 网关、假的 UPnP 路由器、假的 STUN 服务器和假的 HTTP 服务器。测试里不能拿默认的 `ForwardConfig`、`HoleConfig` 去 `Forward::open`、`Hole::punch` 或 `survey`：默认值指向真实的网关和公共的服务器。
