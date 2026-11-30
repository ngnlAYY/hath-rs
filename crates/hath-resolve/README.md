# hath-resolve

[README.md](../../README.md) · [crates/hath-fetch/README.md](../hath-fetch/README.md) · [crates/hath-nat/README.md](../hath-nat/README.md)

把主机名解析成 IPv4 地址，不经 C 库的 `getaddrinfo`。静态链接的程序里，glibc 的 `getaddrinfo` 要到运行时去加载机器上的 glibc（它的 NSS 模块是动态库），链接器为此告警：机器上的得同链接时的是一个版本。所以向外连的两处，`hath-fetch` 和 `hath-nat`，都经这里解析。做法照 glibc 平常的配置（`hosts: files dns`）：读 `/etc/hosts` 和 `/etc/resolv.conf`，向后者写的 DNS 服务器问 A 记录。

不依赖内部 crate，只用 tokio。DNS（RFC 1035）只实现了用得到的那一点。没有用现成的解析器库：`hickory-resolver` 实测让程序大 2.4 MB（21%）、全新的发布构建慢 17 秒，`Cargo.lock` 多 66 个包，而这里要的只是问一个 A 记录。

## 接口

| 接口 | 说明 |
| --- | --- |
| `lookup(host)` | `host` 的 IPv4 地址。空的是它没有 IPv4 地址：名字不存在，名下只有别的记录，或者写的是个 IPv6 地址。错误是问不出来：没有一台 DNS 服务器说得出结果，信息里有最后问的那一台和它怎么了 |

## 行为

- 先后：`host` 写的就是 IPv4 地址，原样给回去，不读任何文件；`/etc/hosts` 里它名下有 IPv4 地址，就是那些；`localhost` 和它下面的名字总是 127.0.0.1，不拿去问（RFC 6761）；不然问 DNS。
- 两个文件每回都重新读，改了立刻算数；读不了的当它是空的。问来的结果不留着：缓存是系统里那台解析器（systemd-resolved、路由器）的事。
- `/etc/resolv.conf` 里认 `nameserver`（只用头三台，IPv6 地址的也问；一台都没写就问 127.0.0.1）、`search` 和 `domain`（后写的算数）、`options` 里的 `ndots`、`timeout`、`attempts`（上下限同 glibc：15、1 到 30 秒、1 到 5 轮）。别的行、别的选项跳过。
- 名字的几个写法挨个问，头一个有地址的算数：以点结尾的只问它自己；点的个数够 `ndots` 的先问它自己，再挨个接上 `search` 里的后缀；不够的反过来。
- 服务器按写的先后问。头一台说得出结果的算数，“不存在”也是结果，不再去问后面的；不答的（等 `timeout` 那么久）、答不了的（SERVFAIL、REFUSED）换下一台，一轮下来都没有结果就再来一轮，一共 `attempts` 轮。
- 先经 UDP 问，答复说装不下（TC）就经 TCP 向同一台再问。查询不带 EDNS。
- 每个查询开一个新的套接字，端口由系统挑，序号随机；套接字连到服务器上，别的地址发来的包内核不交上来；序号、问题同查询对不上的答复不理，接着等。
- 不成其为主机名的名字（有一段是空的、超过 63 个字符，整个超过 253 个字符，或者有字母、数字、连字符、下划线之外的字符）不拿去问，没有地址。
- 回答里除了地址还有别名（CNAME）时只收地址：服务器已经顺着别名问到底了。

## 与 glibc 不一样的地方

- `/etc/nsswitch.conf` 不读，总是先 hosts 文件、后 DNS。靠别的 NSS 模块才解析得出的名字这里解析不出：mDNS 的 `.local`、本机的主机名（`myhostname`）、LDAP 之类。systemd-resolved 照样走得到，经它在 `/etc/resolv.conf` 里留的 127.0.0.53。
- 地址只认写全的四段。`127.1`、`0x7f000001` 这样的写法 glibc 认，这里当成名字。
- 没有 `search`、`domain` 行时不从本机的主机名里猜后缀；环境变量 `LOCALDOMAIN`、`RES_OPTIONS` 不看。
- 等每台服务器都是 `timeout` 那么久；glibc 在服务器多的时候会把头一轮缩短。
- 一台服务器答不了（SERVFAIL）而别的也都没有结果时，直接报错，不再去试 `search` 里剩下的后缀。
- `hosts` 文件里一个名字只列了 IPv6 地址时，这里接着去问 DNS 要它的 A 记录。

## 模块地图

| 路径 | 内容 |
| --- | --- |
| `src/lookup/` | 入口：地址、hosts 文件、localhost、DNS 的先后 |
| `src/system/` | 读 `/etc/hosts` 和 `/etc/resolv.conf`；一个名字该拿去问的几个写法 |
| `src/exchange/` | 向服务器问：轮次、换服务器、UDP 和 TCP |
| `src/message/` | DNS 报文：拼查询，读答复 |

## 测试

都是模块里的单元测试。`src/message` 对着手写的报文字节；`src/system` 对着文件的内容；`src/lookup` 对着回环上的假 DNS 服务器（UDP 和 TCP），不问真实的 DNS 服务器：给 `lookup` 的只有地址和 `localhost`，别的名字都直接交给内部的 `search`，带着指向假服务器的配置。
