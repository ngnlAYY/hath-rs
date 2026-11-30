# hath-site

[README.md](../../README.md) · [apps/hath-rs/README.md](../../apps/hath-rs/README.md#nat-穿透) · [crates/hath-fetch/README.md](../hath-fetch/README.md) · [crates/hath-nat/README.md](../hath-nat/README.md)

E-Hentai 网站上本客户端的 H@H 设置页：读出上面登记的端口，把它改成另一个。打洞穿过 NAT 时公网端口由 NAT 挑，服务器却只照设置页上登记的那个端口来连；RPC 里没有改它的动作，只能像浏览器那样把设置页的表单交回去。另有一个不带 cookie 的检测，看网站够不够得着：没给账号的时候，打洞之前靠它，`--nat-probe` 也靠它。官方客户端和 hath-rust 都没有这一块。内部只依赖 `hath-fetch`。

## 接口

| 接口 | 说明 |
| --- | --- |
| `Account::new(member_id, pass_hash)` | 网站的账号：登录之后浏览器里的两个 cookie，`ipb_member_id` 和 `ipb_pass_hash`。前一个得全是数字，后一个得全是字母和数字，不然是 `None` |
| `SettingsPage::new(fetcher, site, account, client_id)` | 一个客户端的设置页，`{site}/hentaiathome.php?cid={client_id}&act=settings`；`site` 平常是 `SITE`（`https://e-hentai.org`） |
| `SettingsPage::read()` | 读设置页，返回上面的表单 `Form` |
| `SettingsPage::submit(form, port)` | 把 `form` 里的端口换成 `port` 提交回去，别的项原样 |
| `Form::port()`、`locked()` | 页面上登记的端口；端口那一栏是不是锁着 |
| `reach(fetcher, site)` | 看网站够不够得着：不带 cookie 要一下 `{site}/hentaiathome.php`。网站答了（2xx，或者让去登录页的 3xx）就是够得着；没连上，或者答的是 4xx、5xx，是 `SiteError::Fetch` |
| `SiteError` | 网站够不着，设置页没读成、没改成的缘故 |

## 行为

- 表单照浏览器的规矩读：只要带 `f_port` 那一栏的那张表单；没有名字的、禁用的栏不提交；勾选框和单选只有选上的才提交（没有写值的是 `on`）；值里的字符引用（`&amp;` 那样的）换回字符，提交时照 `application/x-www-form-urlencoded` 编码。带名字的提交按钮只有一个时带上它。
- 交回去的只有端口不一样。不替用户勾任何一项：缩小缓存时网站要的那个确认（`f_reducestatic_ok`）也不勾，端口之外什么都没改，用不着它。
- 认不准的表单不提交，`read` 就报 `Unfamiliar`：表单里有 `<select>`、`<textarea>`（这里不会原样送回去），或者带名字的提交按钮不止一个（分不出哪个才是“应用设置”）。送回去的少一项、多一项，改掉的就是用户别的设置。
- 服务器当客户端还在线的时候，网站把端口那一栏锁着（`disabled`）：`Form::locked()` 为真，`submit` 报 `Locked`，什么都不发。解锁要先让服务器知道客户端停了，那是调用方的事。
- 网站收下了表单不等于改成了：`submit` 之后再 `read` 一遍，看端口是不是新的那个。
- 网站不认 cookie 时让去登录页（302）。这里不跟过去，报 `Redirected`：cookie 只交给设置页。
- 有图片代理（`--proxy`）就经它去，连不上代理时直接去。看一回、读一回、交一回各自最多 30 秒。
- 账号的 cookie 只放在请求头里，不进日志，`SiteError` 里也没有它。

## 依据与没有验证过的

设置页要登录了才看得到，写这个 crate 时没有见过真实的那一页，也没有对着真实的网站改过端口。依据是两样：

- 两个改这一页的脚本的写法，[hath-with-natter](https://github.com/taskmgr818/hath-with-natter)（用正则收所有带值的 `<input>`、勾上的勾选框，`f_port` 带 `disabled` 时等着）和 [HatH-STUN-Docker](https://github.com/Oniicyan/HatH-STUN-Docker)（逐栏取值，交回去的是 `settings=1` 加各栏）。地址、cookie 的名字、栏的名字出自它们。
- 不带 cookie 向真实的网站要这一页时看到的：答的是 302，让去同一台主机上的登录页；网页不声明长度，分块发。不带 `cid` 要 `/hentaiathome.php` 答的也是这个 302，`reach` 把它算作够得着，依据就在这里。

所以两头都留了余地：凡是照浏览器的规矩能读的表单都读得了，不靠栏的名字和先后；认不准的宁可不提交。测试里的设置页是照上面的依据拼出来的，不是抓来的。

## 测试

`src/form` 里的单元测试管读表单和编码；`tests/settings_page.rs` 对着本机上的假网站，不连真实的网站。
