//! 命令行。沿用官方客户端的写法：--key=value，--flag 等同于 --flag=true。

use std::mem;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;

use super::config;
use hath_fetch::Local;
use hath_http::MetricsAccess;
use hath_nat::{ForwardConfig, HoleConfig, Protocol};
use hath_protocol::settings::{ApplyError, Settings, setting_key};

pub(crate) const HELP: &str = "\
Usage: hath-rs [--option=value]...

  --config=FILE              Read options from the TOML file FILE first, written
                             there without the leading --, as in port = 4443,
                             enable-h3 = true or cache-dir = \"/srv/hath/cache\".
                             Options on the command line take precedence

Directories:
  --data-dir=DIR             Holds client_login (default: data)
  --cache-dir=DIR            Holds the cached files (default: cache)
  --temp-dir=DIR             Holds files while they are being fetched (default: tmp)
  --download-dir=DIR         Holds downloaded galleries (default: download)
  --log-dir=DIR              Holds log_out and log_err (default: log)

Logging:
  --disable-logging          Keep only warnings and errors in the log files,
                             that is, write log_err but not log_out
  --quiet[=N], -q            Show less on the console: warnings and errors only;
                             with N=2 or -qq errors only, with N=3 or -qqq nothing

Network:
  --port=PORT                Listen on this port instead of the one set on the
                             H@H settings page (for port forwarding to another port)
  --host=ADDRESS             Listen on this IPv4 address only, and make outgoing
                             connections from it (default: any address)
  --interface=NAME           Linux only: use this network interface and no
                             other. Connections are accepted on it and leave
                             through it whatever route the system would pick,
                             so that several clients on one machine can each
                             have a line of their own, even on the same port.
                             The interface needs a route of its own to where
                             the packets go, and reverse path filtering on it
                             must not be strict (rp_filter 0 or 2, not 1). The
                             client does not start when the interface cannot
                             be used
  --max-connections=N        Limit on simultaneous incoming connections
  --disable-ip-origin-check  Accept server commands from any address; needed
                             when a proxy or NAT rewrites the source address
  --disable-flood-control    Do not block addresses that connect too often
  --disable-bwm              Do not limit the upload speed
  --disable-download-bwm     Do not limit the gallery download speed. Without a
                             limit, up to four files of a gallery are
                             downloaded at once; with one, one at a time
  --disable-server-header    Do not send the Server header, by which scanners
                             would tell that this is an H@H client
  --sni-strict               Show the certificate only to those who ask for a
                             name on it, so that scanners trying the bare
                             address do not see whose it is. May turn away
                             visitors that would otherwise have been served
  --enable-metrics           Answer /metrics on the same port with the client's
                             counters in the OpenMetrics format, for Prometheus.
                             Only this machine and private addresses are
                             answered, unless --metrics-token is given; to
                             anyone else there is no such page
  --metrics-token=TOKEN      With --enable-metrics: answer /metrics only to
                             requests that carry the header \"Authorization:
                             Bearer TOKEN\", wherever they come from, this
                             machine included. TOKEN has to be at least 16
                             visible ASCII characters. Better written in FILE:
                             a command line can be read by the other users of
                             the machine
  --enable-h3                Experimental: answer over HTTP/3 as well, on the UDP
                             port with the number of the port the client listens
                             on. Visitors are told to come to that number, so it
                             has to be open and reachable from outside under the
                             same number. Does nothing with --nat-punch
  --proxy=URL                Fetch files from upstream through this proxy:
                             socks5://[USER:PASSWORD@]HOST:PORT or http://...
                             When it cannot be reached, and on the last try of
                             a download, the client connects directly
  --image-proxy-host=HOST    The same proxy, the way the official client names
                             it; --proxy takes precedence
  --image-proxy-type=TYPE    socks (default) or http
  --image-proxy-port=PORT    Default: 1080 for socks, 8080 for http. The client
                             does not start when a type or a port is given
                             but no proxy to go with it
  --dscp=N                   Mark the packets of every connection that leaves
                             this machine or is accepted on it with DSCP N
                             (1-63), for a router or a proxy to tell this
                             client's traffic by; 0 (default) leaves them alone

NAT traversal:
  --nat-forward              Have the router forward the port the client listens
                             on to this machine, over NAT-PMP or UPnP, for as
                             long as the client runs; with --enable-h3 the UDP
                             port as well. With Docker this needs --network host
  --nat-punch                For a full cone NAT (NAT1) on which no port can be
                             forwarded, such as a carrier's: keep a port open
                             through the NAT and listen on it. The NAT picks the
                             public port: it is logged at startup and has to be
                             set on the H@H settings page. --port then names the
                             local port (default: any). With a router of your
                             own between this machine and that NAT, add
                             --nat-forward so that it lets the connections in
  --nat-notify-command=PATH  Run PATH <public-ip> <public-port> once the port is
                             open and wait for it to finish, so that a script
                             can update the settings page
  --nat-stun-servers=LIST    Comma-separated HOST[:PORT] of STUN servers that
                             answer over TCP
  --nat-keepalive-host=HOST[:PORT]
                             HTTP server that keeps the mapping alive
                             (default: www.baidu.com)

Cache:
  --verify-cache             Check the SHA-1 of every cached file before the
                             client starts serving
  --force-background-scan    With --verify-cache, start serving at once and check
                             the files in the background
  --rescan-cache             Look at every cached file at startup instead of
                             relying on the state saved by the last run
  --disable-file-verification
                             Do not check cached files while they are served
  --skip-free-space-check    Do not check the free disk space
  --filesystem-blocksize=N   Block size used to estimate disk usage (default: 4096)
  --max-allowed-filesize=N   Largest file to accept from upstream, in bytes
  --max-filename-length=N    Longest gallery directory name (default: 125)

Process:
  --worker-threads=N         Serve on N threads, 1 to 1024 (default: one per
                             CPU core); fewer take less memory. Reading and
                             checking files is done on further threads, which
                             come and go as they are needed

  --help, -h                 Show this help
  --version, -V              Show the version

The client ID and key are read from the environment variables HATH_CLIENT_ID
and HATH_CLIENT_KEY, or else from <data-dir>/client_login. When neither exists
and a terminal is attached, they are asked for and saved to that file.

Each of the five directories is for one running client: a client pointed at
one that another running client is using does not start.

An option that is not known, or a value that its option cannot take, keeps the
client from starting, on the command line as well as in FILE. Switches take
true or false; on the command line, naming one is enough to turn it on.

Option names are case-insensitive; - and _ are interchangeable. Command lines
written for hath-rust work as they are: -p PORT, -pPORT, and the value of
--port, --host, --cache-dir, --data-dir, --download-dir, --log-dir, --temp-dir,
--max-connection, --proxy and --rpc-server-ip given as a separate argument.
";

/// 工作线程最多要这么多个。系统起不出那么多线程时 runtime 不报错，而是崩在半路上，进程
/// 带着已经起来的线程卡在那里。
const MAX_WORKER_THREADS: u16 = 1024;

/// /metrics 的口令至少这么长。端口是对所有人开着的，短的经不起挨个试；没有写值的选项读成
/// true，也被这一条拦下。
const MIN_METRICS_TOKEN_LENGTH: usize = 16;

/// 图片代理说的协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    Socks,
    Http,
}

/// 只能在命令行上、配置文件里指定的选项；服务器下发的设置改不了它们。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    /// 存放 client_login 的目录。
    pub data_dir: PathBuf,
    /// 缓存目录。
    pub cache_dir: PathBuf,
    /// 从上游下载的文件收进缓存之前放在这里。
    pub temp_dir: PathBuf,
    /// 下载的画廊放在这里。
    pub download_dir: PathBuf,
    /// 日志文件放在这里。
    pub log_dir: PathBuf,
    /// 控制台上略去几级日志。
    pub quiet: u8,
    /// --proxy 给的图片代理的地址。
    proxy: Option<String>,
    image_proxy_host: Option<String>,
    /// None 是没有写：有主机的话，当作 socks。
    image_proxy_kind: Option<ProxyKind>,
    image_proxy_port: Option<u16>,
    /// 只在这个地址上监听，向外连也从它出门；None 是不挑。
    pub host: Option<Ipv4Addr>,
    /// 只走这块网卡：监听拴在它上面，向外连也从它出门；None 是由系统挑。
    pub interface: Option<&'static str>,
    /// 给发出去的包打的 DSCP 标记；0 是不打。
    pub dscp: u8,
    /// 响应里不带 Server 头。
    pub disable_server_header: bool,
    /// 证书只出示给要对了名字的对端。
    pub sni_strict: bool,
    /// 有人来要 /metrics 就把读数给它；给谁，见 metrics_access。
    pub enable_metrics: bool,
    /// /metrics 的口令；None 是没有定。
    pub metrics_token: Option<String>,
    /// 在同号的 UDP 端口上也用 HTTP/3 答复。
    pub enable_h3: bool,
    /// 启动时不信上次留下的缓存清单，每个文件都重新看一遍。
    pub rescan_cache: bool,
    /// 要核对缓存文件的内容时也不等，放到后台去做。
    pub force_background_scan: bool,
    /// 请路由器把监听的端口转进来。
    pub nat_forward: bool,
    /// 用内置的打洞穿过 NAT。
    nat_punch: bool,
    /// 打洞用的本地端口；0 表示由系统挑一个。
    nat_local_port: u16,
    /// 为空时用 hath-nat 自带的列表。
    nat_stun_servers: Vec<String>,
    nat_keepalive_host: Option<String>,
    /// 洞打好之后执行的程序。
    pub nat_notify_command: Option<PathBuf>,
    /// runtime 的工作线程数；None 是每个 CPU 核一个。
    pub worker_threads: Option<NonZeroU16>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            cache_dir: PathBuf::from("cache"),
            temp_dir: PathBuf::from("tmp"),
            download_dir: PathBuf::from("download"),
            log_dir: PathBuf::from("log"),
            quiet: 0,
            proxy: None,
            image_proxy_host: None,
            image_proxy_kind: None,
            image_proxy_port: None,
            host: None,
            interface: None,
            dscp: 0,
            disable_server_header: false,
            sni_strict: false,
            enable_metrics: false,
            metrics_token: None,
            enable_h3: false,
            rescan_cache: false,
            force_background_scan: false,
            nat_forward: false,
            nat_punch: false,
            nat_local_port: 0,
            nat_stun_servers: Vec::new(),
            nat_keepalive_host: None,
            nat_notify_command: None,
            worker_threads: None,
        }
    }
}

impl Options {
    /// 应用一个选项。键的写法规则与 Settings::apply 相同。
    pub(super) fn apply(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        match setting_key(key).as_str() {
            "data_dir" => self.data_dir = directory(value)?,
            "cache_dir" => self.cache_dir = directory(value)?,
            "temp_dir" => self.temp_dir = directory(value)?,
            "download_dir" => self.download_dir = directory(value)?,
            "log_dir" => self.log_dir = directory(value)?,
            // 不带值的 --quiet 是略去一级
            "quiet" if value == "true" => self.quiet = 1,
            "quiet" => self.quiet = typed(value)?,
            "proxy" => self.proxy = Some(value.to_owned()),
            "image_proxy_host" => self.image_proxy_host = Some(value.to_ascii_lowercase()),
            "image_proxy_type" => {
                self.image_proxy_kind = Some(match value.to_ascii_lowercase().as_str() {
                    "socks" => ProxyKind::Socks,
                    "http" => ProxyKind::Http,
                    _ => return Err(ApplyError::Invalid),
                });
            }
            "image_proxy_port" => self.image_proxy_port = Some(typed(value)?),
            "host" => self.host = Some(typed(value)?),
            // 这个名字一直用到客户端退出，开每一个套接字都要拿它：留成 'static 的，各处照抄就行。
            // 空着就是不挑
            "interface" => {
                self.interface = (!value.is_empty()).then(|| &*value.to_owned().leak());
            }
            "disable_server_header" => self.disable_server_header = typed(value)?,
            "sni_strict" => self.sni_strict = typed(value)?,
            "enable_metrics" => self.enable_metrics = typed(value)?,
            "metrics_token" => self.metrics_token = Some(value.to_owned()),
            "enable_h3" => self.enable_h3 = typed(value)?,
            "rescan_cache" => self.rescan_cache = typed(value)?,
            "force_background_scan" => self.force_background_scan = typed(value)?,
            "dscp" => {
                // 标记只有六位
                self.dscp =
                    value.parse().ok().filter(|&dscp| dscp < 64).ok_or(ApplyError::Invalid)?;
            }
            "nat_forward" => self.nat_forward = typed(value)?,
            "nat_punch" => self.nat_punch = typed(value)?,
            "nat_stun_servers" => {
                let servers: Vec<String> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|server| !server.is_empty())
                    .map(str::to_owned)
                    .collect();
                // 一个都没有写出来的话，用上的就是内置的那些公共服务器了
                if servers.is_empty() {
                    return Err(ApplyError::Invalid);
                }
                self.nat_stun_servers = servers;
            }
            "nat_keepalive_host" => self.nat_keepalive_host = Some(value.to_owned()),
            "nat_notify_command" => self.nat_notify_command = Some(PathBuf::from(value)),
            "worker_threads" => {
                let threads: NonZeroU16 = typed(value)?;
                if threads.get() > MAX_WORKER_THREADS {
                    return Err(ApplyError::Invalid);
                }
                self.worker_threads = Some(threads);
            }
            // 官方客户端和 hath-rust 的选项，在这里没有对应的东西：日志的每一条本来就直接落进
            // 文件。照搬它们的命令行时不必为这些告警。
            "use_less_memory" | "flush_logs" | "flush_log" | "silentstart" => {}
            _ => return Err(ApplyError::Unknown),
        }
        Ok(())
    }

    /// 图片代理的地址；没有设置时是 None。
    pub(super) fn image_proxy(&self) -> Option<String> {
        if self.proxy.is_some() {
            return self.proxy.clone();
        }
        let host = self.image_proxy_host.as_deref()?;
        let (scheme, default_port) = match self.image_proxy_kind.unwrap_or(ProxyKind::Socks) {
            // 域名交给代理去解析：要靠代理才连得上的地方，本地的解析结果多半也靠不住
            ProxyKind::Socks => ("socks5h", 1080),
            ProxyKind::Http => ("http", 8080),
        };
        let port = self.image_proxy_port.unwrap_or(default_port);
        Some(format!("{scheme}://{host}:{port}"))
    }

    /// 写了代理的类型或者端口、却没有写它的主机时，落了单的是哪个选项。
    fn stranded_proxy_option(&self) -> Option<&'static str> {
        match (self.image_proxy_kind, self.image_proxy_port) {
            _ if self.proxy.is_some() || self.image_proxy_host.is_some() => None,
            (Some(_), _) => Some("--image-proxy-type"),
            (None, Some(_)) => Some("--image-proxy-port"),
            (None, None) => None,
        }
    }

    /// /metrics 上的读数给谁看。
    pub(super) fn metrics_access(&self) -> MetricsAccess {
        match (self.enable_metrics, &self.metrics_token) {
            (false, _) => MetricsAccess::Nobody,
            (true, None) => MetricsAccess::OwnNetwork,
            (true, Some(token)) => MetricsAccess::Token(token.clone()),
        }
    }

    /// 定了 /metrics 的口令、却用不了它时，是什么缘故。
    fn unusable_metrics_token(&self) -> Option<String> {
        let token = self.metrics_token.as_deref()?;
        if !self.enable_metrics {
            return Some("it needs --enable-metrics as well".to_owned());
        }
        // 口令是写在请求头里出示的：放不进请求头的字符，对端出示不了
        let fits = token.len() >= MIN_METRICS_TOKEN_LENGTH
            && token.bytes().all(|byte| byte.is_ascii_graphic());
        (!fits).then(|| {
            format!(
                "it has to be at least {MIN_METRICS_TOKEN_LENGTH} characters, all of them visible ASCII"
            )
        })
    }

    /// 监听的套接字和向外的连接在本机的这一头。
    pub(super) fn local(&self) -> Local {
        Local {
            // 监听可以不挑地址，出门时“不挑”就是交给系统去挑
            address: self.host.filter(|host| !host.is_unspecified()),
            interface: self.interface,
            dscp: self.dscp,
        }
    }

    /// 打洞用的配置；没有要求打洞时是 None。
    pub(super) fn nat(&self) -> Option<HoleConfig> {
        if !self.nat_punch {
            return None;
        }
        let mut config = HoleConfig {
            interface: self.interface,
            local_port: self.nat_local_port,
            dscp: self.dscp,
            ..HoleConfig::default()
        };
        if let Some(host) = self.host {
            config.local_address = host;
        }
        if !self.nat_stun_servers.is_empty() {
            config.stun_servers.clone_from(&self.nat_stun_servers);
        }
        if let Some(host) = &self.nat_keepalive_host {
            config.keepalive_host.clone_from(host);
        }
        Some(config)
    }

    /// 请路由器转发 protocol 的端口 port 用的配置。
    pub(super) fn forward(&self, protocol: Protocol, port: u16) -> ForwardConfig {
        ForwardConfig {
            protocol,
            port,
            // 路由器把端口转给它看到的那个地址，所以跟它说话也从 --host 出门。找路由器的搜索是
            // 多播，照系统挑的路走不一定出得了局域网；从 --host 出门就出得去
            local_address: self.host.unwrap_or(Ipv4Addr::UNSPECIFIED),
            interface: self.interface,
            ..ForwardConfig::default()
        }
    }
}

/// 把选项的值读成 T；读不成，就是这个值不合适。开关也这样读：只认 true 和 false。
fn typed<T: FromStr>(value: &str) -> Result<T, ApplyError> {
    value.parse().map_err(|_| ApplyError::Invalid)
}

/// 把选项的值读成目录。空着的不合适：那样用上的是工作目录，占不住，多半也不是本意。
fn directory(value: &str) -> Result<PathBuf, ApplyError> {
    if value.is_empty() { Err(ApplyError::Invalid) } else { Ok(PathBuf::from(value)) }
}

/// hath-rust 的写法里，这些选项的值可以另起一个参数。
const VALUE_APART: [&str; 10] = [
    "port",
    "host",
    "cache_dir",
    "data_dir",
    "download_dir",
    "log_dir",
    "temp_dir",
    "max_connection",
    "proxy",
    "rpc_server_ip",
];

/// 把一个参数拆成键和值，没有写值的是 None；不以 -- 开头的不是合法参数。
fn split_arg(arg: &str) -> Option<(&str, Option<&str>)> {
    let arg = arg.strip_prefix("--")?;
    Some(match arg.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (arg, None),
    })
}

/// 命令行上 --config 给的配置文件；给了好几个的话，听最后一个的。
fn config_path(args: &[String]) -> Option<&str> {
    args.iter()
        .rev()
        .filter_map(|arg| split_arg(arg))
        .find(|(key, _)| setting_key(key) == "config")
        // 与别的选项一样，没有写值就是 true：叫这个名字的文件读不到，客户端不启动
        .map(|(_, value)| value.unwrap_or("true"))
}

/// 应用一个选项：先当作只能在本地指定的选项，不认识再当作设置。
fn apply(
    options: &mut Options,
    settings: &mut Settings,
    key: &str,
    value: &str,
) -> Result<(), ApplyError> {
    match options.apply(key, value) {
        Err(ApplyError::Unknown) => settings.apply_strict(key, value),
        result => result,
    }
}

/// 把配置文件里的选项应用上去。
fn apply_config(path: &str, options: &mut Options, settings: &mut Settings) -> Result<(), String> {
    for (key, value) in config::read(path)? {
        apply(options, settings, &key, &value).map_err(|error| format!("{key}: {error}"))?;
    }
    Ok(())
}

/// 不启动的缘故：written 这一处用不了，因为 reason。
fn refusal(written: &str, reason: &str) -> String {
    format!("{written} cannot be used ({reason}); refusing to start.")
}

/// 解析命令行参数，连同 --config 给的配置文件。有一处写错了（不认识的选项、不合适的值）就不
/// 往下走，返回错在哪里：把写错的地方当作没写，客户端就会带着默认值跑起来，用的是别的目录、
/// 别的端口。官方客户端在这里只告警。
pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<(Options, Settings), String> {
    let args: Vec<String> = args.into_iter().collect();
    let mut options = Options::default();
    let mut settings = Settings::default();
    if let Some(path) = config_path(&args) {
        apply_config(path, &mut options, &mut settings)
            .map_err(|reason| refusal(&format!("--config={path}"), &reason))?;
    }
    // 设置里的端口是先设置的生效，好让命令行压过服务器。命令行也要压过配置文件：文件给的
    // 先让开，命令行上没有再放回去
    let configured_port = mem::take(&mut settings.port);
    let mut args = args.into_iter().peekable();
    while let Some(arg) = args.next() {
        // hath-rust 的写法：-q 有几个 q，就略去几级
        if let Some(quiet) = arg.strip_prefix('-').filter(|rest| rest.bytes().all(|q| q == b'q'))
            && !quiet.is_empty()
        {
            options.quiet = u8::try_from(quiet.len()).unwrap_or(u8::MAX);
            continue;
        }
        // hath-rust 的写法：-p 就是 --port，值可以紧跟着写（-p4443、-p=4443）
        let split = match arg.strip_prefix("-p") {
            Some("") => Some(("port", None)),
            Some(port) => Some(("port", Some(port.strip_prefix('=').unwrap_or(port)))),
            None => split_arg(&arg),
        };
        let Some((key, value)) = split else {
            return Err(refusal(&arg, "not an option"));
        };
        // 配置文件在前面已经读过了
        if setting_key(key) == "config" {
            continue;
        }
        // hath-rust 的写法：值另起一个参数
        let apart = match value {
            None if VALUE_APART.contains(&setting_key(key).as_str()) => {
                args.next_if(|next| !next.starts_with('-'))
            }
            _ => None,
        };
        // 与官方客户端一样，没有写值就是 true
        let value = value.or(apart.as_deref()).unwrap_or("true");
        apply(&mut options, &mut settings, key, value)
            .map_err(|error| refusal(&arg, &error.to_string()))?;
    }
    // 当作没有代理的话，本该走代理的连接就直接连出去了
    if let Some(stranded) = options.stranded_proxy_option() {
        return Err(refusal(stranded, "it needs --image-proxy-host as well"));
    }
    // 当作没有口令的话，读数就照没有口令时的规矩给出去了。只提选项的名字，不照抄口令
    if let Some(reason) = options.unusable_metrics_token() {
        return Err(refusal("--metrics-token", &reason));
    }
    if settings.port == 0 {
        settings.port = configured_port;
    }
    if options.nat_punch {
        // 打洞时 --port 指的是本地端口。设置里的那个位置让出来，留给服务器登记的端口：
        // 它要拿来与公网端口对照
        options.nat_local_port = mem::take(&mut settings.port);
    }
    Ok((options, settings))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::iter;

    use super::*;

    /// 仓库里那份包含全部选项的配置示例。
    const EXAMPLE: &str = include_str!("../../../../ops/config/examples/hath-rs.toml");

    /// 解析 args：里面没有写错的地方。
    fn parsed(args: &[&str]) -> (Options, Settings) {
        parse(args.iter().map(|&arg| arg.to_owned())).unwrap()
    }

    /// args 里有一处写错了：客户端不启动时是怎么说的。
    fn refused(args: &[&str]) -> String {
        parse(args.iter().map(|&arg| arg.to_owned())).unwrap_err()
    }

    /// 把 text 写成配置文件，连同 args 一起解析。
    fn parsed_with_config(text: &str, args: &[&str]) -> Result<(Options, Settings), String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        let config = format!("--config={}", file.path().display());
        parse(iter::once(config).chain(args.iter().map(|&arg| arg.to_owned())))
    }

    /// 示例里注释掉的各个选项：# 后面紧跟着名字的那些行，去掉了 #。说明文字的 # 后面有空格。
    fn example_options() -> impl Iterator<Item = &'static str> {
        EXAMPLE
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .filter(|option| option.starts_with(|first: char| first.is_ascii_lowercase()))
    }

    #[test]
    fn the_config_file_comes_first_and_the_command_line_has_the_last_word() {
        let text = "port = 4443\ncache-dir = \"/var/cache/hath\"\nenable-h3 = true\nquiet = 2\nmax_connections = 77\n";
        let (options, settings) = parsed_with_config(text, &[]).unwrap();
        assert_eq!(settings.port, 4443);
        assert_eq!(options.cache_dir, PathBuf::from("/var/cache/hath"));
        assert!(options.enable_h3);
        assert_eq!(options.quiet, 2);
        assert_eq!(settings.max_connections(), 77);

        let args = ["--port=5555", "--enable-h3=false", "--cache-dir=elsewhere"];
        let (options, settings) = parsed_with_config(text, &args).unwrap();
        assert_eq!(settings.port, 5555);
        assert_eq!(options.cache_dir, PathBuf::from("elsewhere"));
        assert!(!options.enable_h3);
        // 命令行上没有提的，还是文件里的
        assert_eq!(options.quiet, 2);
        assert_eq!(settings.max_connections(), 77);
    }

    #[test]
    fn with_nat_punching_the_port_in_the_config_file_names_the_local_port_too() {
        let (options, settings) =
            parsed_with_config("nat-punch = true\nport = 4443\n", &[]).unwrap();
        assert_eq!(options.nat().unwrap().local_port, 4443);
        assert_eq!(settings.port, 0);

        let (options, _) =
            parsed_with_config("port = 4443\n", &["--nat-punch", "--port=5555"]).unwrap();
        assert_eq!(options.nat().unwrap().local_port, 5555);
    }

    #[test]
    fn a_config_file_with_a_mistake_in_it_keeps_the_client_from_starting() {
        let mistakes = [
            ("cach-dir = \"cache\"", "(cach-dir: unknown setting)"),
            ("port = \"https\"", "(port: invalid value)"),
            ("dscp = 64", "(dscp: invalid value)"),
            ("host = \"example.org\"", "(host: invalid value)"),
            ("cache-dir = \"\"", "(cache-dir: invalid value)"),
            // 开关只认 true 和 false
            ("enable-h3 = 1", "(enable-h3: invalid value)"),
            ("disable-bwm = \"yes\"", "(disable-bwm: invalid value)"),
            ("port = [4443]", "(port has to be a string, an integer or true/false)"),
            ("port = 4443\nenable-h3\n", "(line 2: "),
            // 配置文件里不能再指别的配置文件
            ("config = \"other.toml\"", "(config: unknown setting)"),
        ];
        for (text, reason) in mistakes {
            let refusal = parsed_with_config(text, &[]).unwrap_err();
            assert!(refusal.starts_with("--config="), "{refusal}");
            assert!(refusal.contains(reason), "{refusal}");
            assert!(refusal.ends_with("refusing to start."), "{refusal}");
        }
        // 命令行上把同一个选项写对了也不算数：文件里别的地方也可能是错的
        assert!(parsed_with_config("port = \"https\"", &["--port=4443"]).is_err());

        for missing in ["--config=/no/such/dir/hath-rs.toml", "--config"] {
            let refusal = refused(&[missing]);
            assert!(refusal.contains("No such file"), "{refusal}");
        }
    }

    #[test]
    fn of_several_config_files_the_last_one_is_read() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "port = 4443\n").unwrap();
        let last = format!("--Config={}", file.path().display());

        let (_, settings) = parse(["--config=/no/such/file".to_owned(), last]).unwrap();
        assert_eq!(settings.port, 4443);
    }

    #[test]
    fn the_example_config_sets_nothing_as_it_is_and_every_option_in_it_is_understood() {
        let (options, settings) = parsed_with_config(EXAMPLE, &[]).unwrap();
        assert_eq!(options, Options::default());
        assert_eq!(settings.port, 0);
        assert_eq!(settings.max_connections(), Settings::default().max_connections());

        // 把注释掉的选项全都打开
        let enabled: String = example_options().flat_map(|option| [option, "\n"]).collect();
        let (options, settings) = parsed_with_config(&enabled, &[]).unwrap();
        assert_eq!(options.interface, Some("eth1"));
        assert_eq!(options.image_proxy().as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(settings.disable_bwm && settings.verify_cache);
        // 打洞时 port 指的是本地端口
        assert_eq!(options.nat().unwrap().local_port, 4443);
    }

    #[test]
    fn the_example_config_has_every_option_the_help_lists_each_explained_right_above() {
        let name_of = |written: &'static str| {
            let end = written.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
            &written[..end.unwrap_or(written.len())]
        };
        let listed: BTreeSet<&str> = HELP
            .lines()
            .filter_map(|line| line.strip_prefix("  --"))
            .map(name_of)
            // 这三个只在命令行上才有意思
            .filter(|name| !["config", "help", "version"].contains(name))
            .collect();
        let shown: BTreeSet<&str> = example_options().map(name_of).collect();
        assert_eq!(shown, listed);
        assert_eq!(example_options().count(), shown.len(), "an option is shown twice");

        let lines: Vec<&str> = EXAMPLE.lines().collect();
        for pair in lines.windows(2) {
            if pair[1].starts_with('#') && example_options().any(|option| option == &pair[1][1..]) {
                assert!(pair[0].starts_with("# 可选"), "{} is not explained", pair[1]);
            }
        }
    }

    #[test]
    fn splits_arguments_like_the_official_client() {
        assert_eq!(split_arg("--port=4443"), Some(("port", Some("4443"))));
        assert_eq!(split_arg("--rpc-path=17/rpc?a=b"), Some(("rpc-path", Some("17/rpc?a=b"))));
        assert_eq!(split_arg("--flag"), Some(("flag", None)));
        assert_eq!(split_arg("-port=4443"), None);
        assert_eq!(split_arg("port=4443"), None);
    }

    #[test]
    fn command_lines_written_for_hath_rust_work_as_they_are() {
        let args = [
            "-p",
            "4443",
            "--cache-dir",
            "/var/cache/hath",
            "--max-connection",
            "77",
            "--enable-h3",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "-qq",
        ];
        let (options, settings) = parsed(&args);
        assert_eq!(settings.port, 4443);
        assert_eq!(options.cache_dir, PathBuf::from("/var/cache/hath"));
        assert_eq!(settings.max_connections(), 77);
        assert!(options.enable_h3);
        assert_eq!(options.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert_eq!(options.quiet, 2);

        // 短选项的值也可以紧跟着写
        for attached in ["-p4443", "-p=4443"] {
            assert_eq!(parsed(&[attached]).1.port, 4443, "{attached}");
        }

        // 值不会从下一个选项那里拿
        for port in ["--port", "-p"] {
            let refusal = refused(&[port, "--enable-h3"]);
            assert!(refusal.starts_with(&format!("{port} cannot be used (invalid value)")));
        }
        assert!(refused(&["-p=https"]).starts_with("-p=https cannot be used (invalid value)"));
        // 别的选项后面另起的参数不是它的值
        let refusal = refused(&["--enable-h3", "false"]);
        assert!(refusal.starts_with("false cannot be used (not an option)"), "{refusal}");
    }

    #[test]
    fn routes_arguments_to_options_and_settings() {
        let args = ["--Data-Dir=/var/lib/hath", "--port=4443", "--max_connections=77"];
        let (options, settings) = parsed(&args);
        assert_eq!(options.data_dir, PathBuf::from("/var/lib/hath"));
        assert_eq!(settings.port, 4443);
        assert_eq!(settings.max_connections(), 77);
    }

    #[test]
    fn whatever_is_written_wrong_keeps_the_client_from_starting() {
        let mistakes = [
            ("stray", "stray cannot be used (not an option)"),
            ("-", "- cannot be used (not an option)"),
            ("--no-such-option=1", "--no-such-option=1 cannot be used (unknown setting)"),
            ("--throttle-bytes=abc", "--throttle-bytes=abc cannot be used (invalid value)"),
            ("--quiet=loud", "--quiet=loud cannot be used (invalid value)"),
            ("--image-proxy-type=ftp", "--image-proxy-type=ftp cannot be used (invalid value)"),
            (
                "--rpc-server-ip=example.org",
                "--rpc-server-ip=example.org cannot be used (invalid value)",
            ),
        ];
        for (written, said) in mistakes {
            // 写对了的排在它前面还是后面都一样
            for args in [[written, "--port=4443"], ["--port=4443", written]] {
                let refusal = refused(&args);
                assert!(refusal.starts_with(said), "{refusal}");
                assert!(refusal.ends_with("refusing to start."), "{refusal}");
            }
        }
    }

    #[test]
    fn a_directory_has_to_be_named() {
        for option in ["--data-dir", "--cache-dir", "--temp-dir", "--download-dir", "--log-dir"] {
            let unnamed = format!("{option}=");
            assert!(refused(&[&unnamed]).contains("(invalid value)"), "{unnamed}");
            // 要用工作目录的话，写出来
            assert!(parse([format!("{option}=.")]).is_ok(), "{option}");
        }
    }

    #[test]
    fn a_switch_is_true_or_false_and_nothing_else() {
        // 一个是只能在本地指定的选项，一个是设置
        let on = |args: &[&str]| {
            let (options, settings) = parsed(args);
            (options.enable_h3, settings.disable_bwm)
        };
        assert_eq!(on(&[]), (false, false));
        assert_eq!(on(&["--enable-h3", "--disable-bwm"]), (true, true));
        assert_eq!(on(&["--enable-h3=true", "--disable-bwm=true"]), (true, true));
        let off = ["--enable-h3", "--enable-h3=false", "--disable-bwm", "--disable-bwm=false"];
        assert_eq!(on(&off), (false, false));

        for wrong in ["yes", "1", "TRUE", "on", ""] {
            for switch in ["--enable-h3", "--disable-bwm"] {
                let written = format!("{switch}={wrong}");
                assert!(refused(&[&written]).contains("(invalid value)"), "{written}");
            }
        }
    }

    #[test]
    fn the_image_proxy_defaults_to_socks_on_its_usual_port() {
        let proxy = |args: &[&str]| parsed(args).0.image_proxy();
        assert_eq!(proxy(&[]), None);
        assert_eq!(
            proxy(&["--image-proxy-host=Proxy.Local"]).as_deref(),
            Some("socks5h://proxy.local:1080")
        );
        assert_eq!(
            proxy(&["--image-proxy-host=10.0.0.1", "--image-proxy-type=http"]).as_deref(),
            Some("http://10.0.0.1:8080")
        );
        assert_eq!(
            proxy(&[
                "--image-proxy-host=10.0.0.1",
                "--image-proxy-type=socks",
                "--image-proxy-port=9050"
            ])
            .as_deref(),
            Some("socks5h://10.0.0.1:9050")
        );
        // hath-rust 的写法给的是整个地址，两种都给了就听它的
        assert_eq!(
            proxy(&["--proxy=socks5://User:Pass@Proxy.Local:1080", "--image-proxy-host=10.0.0.1"])
                .as_deref(),
            Some("socks5://User:Pass@Proxy.Local:1080")
        );
    }

    #[test]
    fn a_proxy_type_or_port_without_a_proxy_is_not_passed_over() {
        // 当作没有代理的话，本该走代理的连接就直接连出去了
        let stranded = [
            ("--image-proxy-type", "--image-proxy-type=socks", "image-proxy-type = \"socks\""),
            ("--image-proxy-port", "--image-proxy-port=9050", "image-proxy-port = 9050"),
        ];
        for (option, argument, line) in stranded {
            let said = format!("{option} cannot be used (it needs --image-proxy-host as well)");
            assert!(refused(&[argument]).starts_with(&said), "{argument}");
            assert!(parsed_with_config(line, &[]).unwrap_err().starts_with(&said), "{line}");

            // 主机写在哪里都算数；--proxy 给的是整个地址，有它也算有代理
            parsed_with_config(line, &["--image-proxy-host=10.0.0.1"]).unwrap();
            parsed(&[argument, "--image-proxy-host=10.0.0.1"]);
            parsed(&[argument, "--proxy=socks5://127.0.0.1:1080"]);
        }
    }

    #[test]
    fn with_nat_punching_the_port_option_names_the_local_port() {
        let args = ["--nat-punch", "--port=4443", "--nat-stun-servers=a.example, b.example:3479,"];
        let (options, settings) = parsed(&args);
        let config = options.nat().unwrap();
        assert_eq!(config.local_port, 4443);
        assert_eq!(config.stun_servers, ["a.example", "b.example:3479"]);
        assert_eq!(config.keepalive_host, HoleConfig::default().keepalive_host);
        assert_eq!(settings.port, 0);

        let (options, settings) = parsed(&["--port=4443"]);
        assert!(options.nat().is_none());
        assert_eq!(settings.port, 4443);
    }

    #[test]
    fn a_list_of_stun_servers_names_at_least_one() {
        for empty in ["--nat-stun-servers=", "--nat-stun-servers=,", "--nat-stun-servers= , "] {
            let said = format!("{empty} cannot be used (invalid value)");
            assert!(refused(&["--nat-punch", empty]).starts_with(&said), "{empty}");
        }
        assert!(parsed_with_config("nat-stun-servers = \",\"", &[]).is_err());
    }

    #[test]
    fn the_host_is_where_to_listen_and_where_to_leave_from() {
        assert_eq!(parsed(&[]).0.local(), Local::default());

        let (options, _) = parsed(&["--host=192.0.2.7", "--dscp=10", "--nat-punch"]);
        assert_eq!(options.host, Some(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(options.local(), Local { address: options.host, interface: None, dscp: 10 });
        assert_eq!(options.nat().unwrap().local_address, Ipv4Addr::new(192, 0, 2, 7));
        let forward = options.forward(Protocol::Udp, 4443);
        assert_eq!((forward.protocol, forward.port), (Protocol::Udp, 4443));
        assert_eq!(forward.local_address, Ipv4Addr::new(192, 0, 2, 7));

        // 在所有地址上监听，不等于从“所有地址”出门
        let (options, _) = parsed(&["--host=0.0.0.0", "--nat-punch"]);
        assert_eq!(options.local(), Local::default());
        assert_eq!(options.nat().unwrap().local_address, Ipv4Addr::UNSPECIFIED);
        assert_eq!(options.forward(Protocol::Tcp, 4443).local_address, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn the_interface_is_for_every_socket_the_client_opens() {
        let (options, _) = parsed(&["--interface=eth1", "--nat-punch"]);
        assert_eq!(options.interface, Some("eth1"));
        assert_eq!(options.local().interface, Some("eth1"));
        assert_eq!(options.nat().unwrap().interface, Some("eth1"));
        assert_eq!(options.forward(Protocol::Tcp, 4443).interface, Some("eth1"));

        for unset in ["--nat-punch", "--interface="] {
            assert_eq!(parsed(&[unset]).0.interface, None, "{unset}");
        }
        let (options, _) = parsed(&["--nat-punch"]);
        assert_eq!(options.local().interface, None);
        assert_eq!(options.nat().unwrap().interface, None);
        assert_eq!(options.forward(Protocol::Tcp, 4443).interface, None);
    }

    #[test]
    fn a_host_that_is_not_an_ipv4_address_is_not_passed_over() {
        // 当作没写的话，就成了在所有的地址上监听
        for wrong in ["--host=::", "--host=example.org", "--host"] {
            let refusal = refused(&[wrong]);
            assert!(refusal.starts_with(&format!("{wrong} cannot be used (invalid value)")));
        }
    }

    #[test]
    fn the_console_can_be_told_to_say_less() {
        assert_eq!(parsed(&[]).0.quiet, 0);
        assert_eq!(parsed(&["--quiet"]).0.quiet, 1);
        assert_eq!(parsed(&["--quiet=2"]).0.quiet, 2);
        assert_eq!(parsed(&["-q"]).0.quiet, 1);
        assert_eq!(parsed(&["-qqq"]).0.quiet, 3);
    }

    #[test]
    fn where_the_logs_go_and_whether_they_are_kept_is_up_to_the_command_line() {
        let (options, settings) = parsed(&[]);
        assert_eq!(options.log_dir, PathBuf::from("log"));
        assert!(!settings.disable_logging);

        let (options, settings) = parsed(&["--log-dir=/var/log/hath", "--disable-logging"]);
        assert_eq!(options.log_dir, PathBuf::from("/var/log/hath"));
        assert!(settings.disable_logging);
    }

    #[test]
    fn the_number_of_worker_threads_is_left_to_the_runtime_unless_given() {
        let threads = |args: &[&str]| parsed(args).0.worker_threads.map(NonZeroU16::get);
        assert_eq!(threads(&[]), None);
        assert_eq!(threads(&["--worker-threads=2"]), Some(2));
        assert_eq!(threads(&["--worker-threads=1024"]), Some(1024));
        for wrong in ["=0", "=-1", "=many", "=1025", "=65536", ""] {
            let wrong = &format!("--worker-threads{wrong}");
            assert!(refused(&[wrong]).contains("(invalid value)"), "{wrong}");
        }
    }

    #[test]
    fn the_mark_has_to_fit_in_six_bits() {
        let dscp = |args: &[&str]| parsed(args).0.dscp;
        assert_eq!(dscp(&[]), 0);
        assert_eq!(dscp(&["--dscp=10"]), 10);
        assert_eq!(dscp(&["--dscp=63"]), 63);
        for odd in ["--dscp=64", "--dscp=-1", "--dscp=af11", "--dscp"] {
            assert!(refused(&[odd]).contains("(invalid value)"), "{odd}");
        }

        let (options, _) = parsed(&["--nat-punch", "--dscp=10"]);
        assert_eq!(options.nat().unwrap().dscp, 10);
    }

    #[test]
    fn port_forwarding_is_asked_for_on_its_own_or_together_with_punching() {
        let asked = |args: &[&str]| {
            let (options, _) = parsed(args);
            (options.nat_forward, options.nat().is_some())
        };
        assert_eq!(asked(&[]), (false, false));
        assert_eq!(asked(&["--nat-forward"]), (true, false));
        assert_eq!(asked(&["--nat_forward=false"]), (false, false));
        assert_eq!(asked(&["--nat-punch", "--nat-forward"]), (true, true));
    }

    #[test]
    fn the_metrics_are_kept_to_ourselves_unless_asked_for() {
        let enabled = |args: &[&str]| parsed(args).0.enable_metrics;
        assert!(!enabled(&[]));
        assert!(enabled(&["--enable-metrics"]));
        assert!(!enabled(&["--enable_metrics=false"]));
    }

    #[test]
    fn a_token_for_the_metrics_changes_who_is_shown_them() {
        let token = "0123456789abcdef";
        let shown_to = |options: Options| match options.metrics_access() {
            MetricsAccess::Nobody => "nobody".to_owned(),
            MetricsAccess::OwnNetwork => "its own network".to_owned(),
            MetricsAccess::Token(token) => format!("whoever presents {token}"),
        };
        assert_eq!(shown_to(parsed(&[]).0), "nobody");
        assert_eq!(shown_to(parsed(&["--enable-metrics"]).0), "its own network");

        let presenting = format!("whoever presents {token}");
        let argument = format!("--metrics-token={token}");
        assert_eq!(shown_to(parsed(&["--enable-metrics", &argument]).0), presenting);
        let lines = format!("enable-metrics = true\nmetrics-token = \"{token}\"");
        assert_eq!(shown_to(parsed_with_config(&lines, &[]).unwrap().0), presenting);
    }

    #[test]
    fn a_metrics_token_that_cannot_be_used_is_not_passed_over_and_not_repeated() {
        // 当作没有口令的话，读数就照没有口令时的规矩给出去了
        let stranded = "--metrics-token cannot be used (it needs --enable-metrics as well)";
        let token = "--metrics-token=0123456789abcdef";
        assert!(refused(&[token]).starts_with(stranded));
        assert!(refused(&["--enable-metrics=false", token]).starts_with(stranded));
        let line = "metrics-token = \"0123456789abcdef\"";
        assert!(parsed_with_config(line, &[]).unwrap_err().starts_with(stranded));

        let unfit = "--metrics-token cannot be used (it has to be at least 16 characters, all of them visible ASCII)";
        let tokens = ["fifteen-letters", "with a space in it", "口令口令口令口令口令口令"];
        for token in tokens {
            let said = refused(&["--enable-metrics", &format!("--metrics-token={token}")]);
            assert!(said.starts_with(unfit), "{said}");
            assert!(!said.contains(token), "{said}");

            let lines = format!("enable-metrics = true\nmetrics-token = \"{token}\"");
            let said = parsed_with_config(&lines, &[]).unwrap_err();
            assert!(said.starts_with(unfit), "{said}");
            assert!(!said.contains(token), "{said}");
        }
        // 没有写值的选项读成 true；空着的也不是口令
        for valueless in ["--metrics-token", "--metrics-token="] {
            assert!(refused(&["--enable-metrics", valueless]).starts_with(unfit), "{valueless}");
        }
    }

    #[test]
    fn http3_is_answered_only_when_asked_for() {
        let enabled = |args: &[&str]| parsed(args).0.enable_h3;
        assert!(!enabled(&[]));
        assert!(enabled(&["--enable-h3"]));
        assert!(!enabled(&["--enable_h3=false"]));
    }

    #[test]
    fn the_certificate_is_shown_to_everyone_unless_told_otherwise() {
        let strict = |args: &[&str]| parsed(args).0.sni_strict;
        assert!(!strict(&[]));
        assert!(strict(&["--sni-strict"]));
    }

    #[test]
    fn the_cache_scan_follows_the_options_of_both_other_clients() {
        let scan = |args: &[&str]| {
            let options = parsed(args).0;
            (options.rescan_cache, options.force_background_scan)
        };
        assert_eq!(scan(&[]), (false, false));
        assert_eq!(scan(&["--rescan-cache"]), (true, false));
        assert_eq!(scan(&["--force-background-scan"]), (false, true));
        assert_eq!(scan(&["--rescan_cache=false", "--force_background_scan=true"]), (false, true));
    }

    #[test]
    fn options_of_the_official_client_that_mean_nothing_here_are_accepted() {
        let mut options = Options::default();
        for key in ["use_less_memory", "flush-logs", "flush_log", "silentstart"] {
            assert_eq!(options.apply(key, "true"), Ok(()));
        }
        assert_eq!(options, Options::default());
    }
}
