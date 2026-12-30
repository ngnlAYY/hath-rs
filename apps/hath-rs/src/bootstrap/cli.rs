//! CLI and TOML option parsing (--key=value, --flag == --flag=true).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;

use super::config;
use crate::fetch::Local;
use crate::http::{LocalLimits, MetricsAccess};
use crate::nat::{ForwardConfig, HoleConfig, Protocol};
use crate::resolve::Dns;
use hath_protocol::settings::{ApplyError, Settings, setting_key};

const MAX_WORKER_THREADS: u16 = 1024;
const MIN_METRICS_TOKEN_LENGTH: usize = 16;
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

/// --image-proxy-type=socks 的代理：网址的 scheme 和缺省端口。
const SOCKS: (&str, u16) = ("socks5h", 1080);

/// The config file as it was last read, and the command line it was read for: what it takes to
/// read the options again when the file changes while the client runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    pub(super) path: String,
    args: Vec<String>,
    entries: Vec<(String, String)>,
}

impl Written {
    /// Takes what the file holds now. When that is what it held when it was last read, the
    /// answer is `None`; otherwise it is the options as they come out of the file and the command
    /// line now, and the names of the options other than the limits that the file changed.
    /// A file that cannot be used is an error, and what was last read stays.
    pub(super) fn reread(
        &mut self,
        text: io::Result<String>,
    ) -> Result<Option<(Options, Vec<String>)>, String> {
        let flag = format!("--config={}", self.path);
        let entries = config::parse(text).map_err(|reason| refusal(&flag, &reason))?;
        if entries == self.entries {
            return Ok(None);
        }
        let (options, _) = read(&self.args, Some((&flag, &entries)))?;
        let others = changed_besides_limits(&self.entries, &entries);
        self.entries = entries;
        Ok(Some((options, others)))
    }
}

fn changed_besides_limits(old: &[(String, String)], new: &[(String, String)]) -> Vec<String> {
    let by_key = |entries: &[(String, String)]| -> BTreeMap<String, String> {
        entries.iter().map(|(key, value)| (setting_key(key), value.clone())).collect()
    };
    let (old, new) = (by_key(old), by_key(new));
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter(|key| !key.starts_with("limit_") && old.get(*key) != new.get(*key))
        .map(|key| key.replace('_', "-"))
        .collect()
}

/// 解析出来的选项。`Options::default()` 的五个目录是空的，命令行上的缺省目录由 `read` 给出。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub config: Option<Written>,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub download_dir: PathBuf,
    pub log_dir: PathBuf,
    pub quiet: u8,
    proxy: Option<String>,
    image_proxy_host: Option<String>,
    image_proxy_scheme: Option<(&'static str, u16)>,
    image_proxy_port: Option<u16>,
    pub host: Option<Ipv4Addr>,
    pub interface: Option<&'static str>,
    pub dscp: u8,
    dns: Dns,
    pub disable_server_header: bool,
    pub sni_strict: bool,
    pub enable_metrics: bool,
    pub metrics_token: Option<String>,
    pub enable_h3: bool,
    pub limits: LocalLimits,
    pub rescan_cache: bool,
    pub force_background_scan: bool,
    pub shared_cache: bool,
    pub nat_forward: bool,
    pub nat_probe: bool,
    nat_punch: bool,
    nat_local_port: u16,
    nat_stun_servers: Option<Vec<String>>,
    nat_keepalive_host: Option<String>,
    pub nat_notify_command: Option<PathBuf>,
    pub worker_threads: Option<NonZeroU16>,
}

impl Options {
    /// 一个选项，键名不分大小写，- 与 _ 通用；不是本程序自己的选项就交给服务器设置那一份。
    fn apply(&mut self, settings: &mut Settings, key: &str, value: &str) -> Result<(), ApplyError> {
        match setting_key(key).as_str() {
            "data_dir" => self.data_dir = directory(value)?,
            "cache_dir" => self.cache_dir = directory(value)?,
            "temp_dir" => self.temp_dir = directory(value)?,
            "download_dir" => self.download_dir = directory(value)?,
            "log_dir" => self.log_dir = directory(value)?,
            "quiet" if value == "true" => self.quiet = 1,
            "quiet" => self.quiet = typed(value)?,
            "proxy" => self.proxy = Some(value.to_owned()),
            "image_proxy_host" => self.image_proxy_host = Some(value.to_ascii_lowercase()),
            "image_proxy_type" => {
                self.image_proxy_scheme = Some(match value.to_ascii_lowercase().as_str() {
                    "socks" => SOCKS,
                    "http" => ("http", 8080),
                    _ => return Err(ApplyError::Invalid),
                });
            }
            "image_proxy_port" => self.image_proxy_port = Some(typed(value)?),
            "host" => self.host = Some(typed(value)?),
            "interface" => {
                self.interface = (!value.is_empty()).then(|| &*value.to_owned().leak());
            }
            "disable_server_header" => self.disable_server_header = typed(value)?,
            "sni_strict" => self.sni_strict = typed(value)?,
            "enable_metrics" => self.enable_metrics = typed(value)?,
            "metrics_token" => self.metrics_token = Some(value.to_owned()),
            "enable_h3" => self.enable_h3 = typed(value)?,
            "limit_connections" => self.limits.connections = typed(value)?,
            "limit_connections_per_address" => self.limits.connections_per_address = typed(value)?,
            "limit_upload" => self.limits.upload = typed(value)?,
            "limit_upload_per_connection" => self.limits.upload_per_connection = typed(value)?,
            "rescan_cache" => self.rescan_cache = typed(value)?,
            "force_background_scan" => self.force_background_scan = typed(value)?,
            "shared_cache" => self.shared_cache = typed(value)?,
            "dscp" => {
                self.dscp =
                    value.parse().ok().filter(|&dscp| dscp < 64).ok_or(ApplyError::Invalid)?;
            }
            "dns" => self.dns = Dns::parse(value).ok_or(ApplyError::Invalid)?,
            "nat_forward" => self.nat_forward = typed(value)?,
            "nat_punch" => self.nat_punch = typed(value)?,
            "nat_stun_servers" => {
                let servers = value.split(',').map(str::trim).filter(|s| !s.is_empty());
                let servers: Vec<String> = servers.map(str::to_owned).collect();
                if servers.is_empty() {
                    return Err(ApplyError::Invalid);
                }
                self.nat_stun_servers = Some(servers);
            }
            "nat_keepalive_host" => self.nat_keepalive_host = Some(value.to_owned()),
            "nat_notify_command" => self.nat_notify_command = Some(PathBuf::from(value)),
            "worker_threads" => {
                let threads =
                    typed(value).ok().filter(|t: &NonZeroU16| t.get() <= MAX_WORKER_THREADS);
                self.worker_threads = Some(threads.ok_or(ApplyError::Invalid)?);
            }
            // Legacy options from official/hath-rust clients that are no-ops here.
            "use_less_memory" | "flush_logs" | "flush_log" | "silentstart" => {}
            _ => return settings.apply_strict(key, value),
        }
        Ok(())
    }

    pub(super) fn image_proxy(&self) -> Option<String> {
        if self.proxy.is_some() {
            return self.proxy.clone();
        }
        let host = self.image_proxy_host.as_deref()?;
        let (scheme, default_port) = self.image_proxy_scheme.unwrap_or(SOCKS);
        Some(format!("{scheme}://{host}:{}", self.image_proxy_port.unwrap_or(default_port)))
    }

    fn stranded_proxy_option(&self) -> Option<&'static str> {
        match (self.image_proxy_scheme, self.image_proxy_port) {
            _ if self.proxy.is_some() || self.image_proxy_host.is_some() => None,
            (Some(_), _) => Some("--image-proxy-type"),
            (None, Some(_)) => Some("--image-proxy-port"),
            (None, None) => None,
        }
    }

    pub(super) fn metrics_access(&self) -> MetricsAccess {
        match (self.enable_metrics, &self.metrics_token) {
            (false, _) => MetricsAccess::Nobody,
            (true, None) => MetricsAccess::OwnNetwork,
            (true, Some(token)) => MetricsAccess::Token(token.clone()),
        }
    }

    fn unusable_metrics_token(&self) -> Option<String> {
        let token = self.metrics_token.as_deref()?;
        if !self.enable_metrics {
            return Some("it needs --enable-metrics as well".to_owned());
        }
        let fits = token.len() >= MIN_METRICS_TOKEN_LENGTH
            && token.bytes().all(|byte| byte.is_ascii_graphic());
        (!fits).then(|| {
            format!(
                "it has to be at least {MIN_METRICS_TOKEN_LENGTH} characters, all of them visible ASCII"
            )
        })
    }

    pub(super) fn limits_set(&self) -> Vec<(&'static str, u64)> {
        [
            ("--limit-connections", self.limits.connections),
            ("--limit-connections-per-address", self.limits.connections_per_address),
            ("--limit-upload", self.limits.upload),
            ("--limit-upload-per-connection", self.limits.upload_per_connection),
        ]
        .into_iter()
        .filter(|&(_, limit)| limit > 0)
        .collect()
    }

    pub(super) fn local(&self) -> Local {
        Local {
            address: self.host.filter(|host| !host.is_unspecified()),
            interface: self.interface,
            dscp: self.dscp,
            dns: self.dns,
        }
    }

    pub(super) fn nat(&self) -> Option<HoleConfig> {
        self.nat_punch.then(|| self.hole())
    }

    pub(super) fn hole(&self) -> HoleConfig {
        let default = HoleConfig::default();
        HoleConfig {
            local_address: self.host.unwrap_or(Ipv4Addr::UNSPECIFIED),
            interface: self.interface,
            local_port: self.nat_local_port,
            stun_servers: self.nat_stun_servers.clone().unwrap_or(default.stun_servers),
            keepalive_host: self.nat_keepalive_host.clone().unwrap_or(default.keepalive_host),
            dscp: self.dscp,
            dns: self.dns,
            ..default
        }
    }

    pub(super) fn forward(&self, protocol: Protocol, port: u16) -> ForwardConfig {
        ForwardConfig {
            protocol,
            port,
            local_address: self.host.unwrap_or(Ipv4Addr::UNSPECIFIED),
            interface: self.interface,
            ..ForwardConfig::default()
        }
    }
}

fn typed<T: FromStr>(value: &str) -> Result<T, ApplyError> {
    value.parse().map_err(|_| ApplyError::Invalid)
}

fn directory(value: &str) -> Result<PathBuf, ApplyError> {
    if value.is_empty() { Err(ApplyError::Invalid) } else { Ok(PathBuf::from(value)) }
}

fn split_arg(arg: &str) -> Option<(&str, Option<&str>)> {
    let arg = arg.strip_prefix("--")?;
    Some(match arg.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (arg, None),
    })
}

fn config_path(args: &[String]) -> Option<&str> {
    args.iter()
        .rev()
        .filter_map(|arg| split_arg(arg))
        .find(|(key, _)| setting_key(key) == "config")
        .map(|(_, value)| value.unwrap_or("true"))
}

fn refusal(written: &str, reason: &str) -> String {
    format!("{written} cannot be used ({reason})")
}

pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<(Options, Settings), String> {
    let args: Vec<String> = args.into_iter().collect();
    parse_with_config(args).map_err(|refusal| format!("{refusal}; refusing to start."))
}

fn parse_with_config(args: Vec<String>) -> Result<(Options, Settings), String> {
    let Some(path) = config_path(&args).map(str::to_owned) else {
        return read(&args, None);
    };
    let flag = format!("--config={path}");
    let entries =
        config::parse(fs::read_to_string(&path)).map_err(|reason| refusal(&flag, &reason))?;
    let (mut options, settings) = read(&args, Some((&flag, &entries)))?;
    options.config = Some(Written { path, args, entries });
    Ok((options, settings))
}

/// Options as they come out of the config file's entries (`config`, with the flag that named
/// the file) and then the command line, which takes precedence.
fn read(
    args: &[String],
    config: Option<(&str, &[(String, String)])>,
) -> Result<(Options, Settings), String> {
    let mut options = Options {
        data_dir: "data".into(),
        cache_dir: "cache".into(),
        temp_dir: "tmp".into(),
        download_dir: "download".into(),
        log_dir: "log".into(),
        ..Options::default()
    };
    let mut settings = Settings::default();
    if let Some((flag, entries)) = config {
        for (key, value) in entries {
            options
                .apply(&mut settings, key, value)
                .map_err(|error| refusal(flag, &format!("{key}: {error}")))?;
        }
    }
    // Preserve config-file port unless overridden by CLI.
    let configured_port = mem::take(&mut settings.port);
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        if let Some(quiet) = arg.strip_prefix('-').filter(|rest| rest.bytes().all(|q| q == b'q'))
            && !quiet.is_empty()
        {
            options.quiet = u8::try_from(quiet.len()).unwrap_or(u8::MAX);
            continue;
        }
        let split = match arg.strip_prefix("-p") {
            Some("") => Some(("port", None)),
            Some(port) => Some(("port", Some(port.strip_prefix('=').unwrap_or(port)))),
            None => split_arg(arg),
        };
        let Some((key, value)) = split else {
            return Err(refusal(arg, "not an option"));
        };
        let norm = setting_key(key);
        if norm == "config" {
            continue;
        }
        let apart = value.is_none() && VALUE_APART.contains(&norm.as_str());
        let apart = apart.then(|| args.next_if(|next| !next.starts_with('-'))).flatten();
        let value = value.or_else(|| apart.map(String::as_str)).unwrap_or("true");
        let applied = match norm.as_str() {
            "nat_probe" => typed(value).map(|probe| options.nat_probe = probe),
            _ => options.apply(&mut settings, key, value),
        };
        applied.map_err(|error| refusal(arg, &error.to_string()))?;
    }
    if let Some(stranded) = options.stranded_proxy_option() {
        return Err(refusal(stranded, "it needs --image-proxy-host as well"));
    }
    if let Some(reason) = options.unusable_metrics_token() {
        return Err(refusal("--metrics-token", &reason));
    }
    if options.nat_punch && options.nat_stun_servers.as_ref().is_some_and(|s| s.len() == 1) {
        return Err(refusal(
            "--nat-stun-servers",
            "--nat-punch takes two servers to see how the NAT maps",
        ));
    }
    if settings.disable_ip_origin_check
        && let Some(&(limit, _)) = options.limits_set().first()
    {
        return Err(refusal(
            limit,
            "with --disable-ip-origin-check every address counts as the H@H server, which the limit leaves alone",
        ));
    }
    if settings.port == 0 {
        settings.port = configured_port;
    }
    if options.nat_punch {
        options.nat_local_port = mem::take(&mut settings.port);
    }
    Ok((options, settings))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;
    use crate::bootstrap::help::HELP;

    const EXAMPLE: &str = include_str!("../../../../ops/config/examples/hath-rs.toml");
    const TOKEN: &str = "0123456789abcdef";

    /// `line` 按空白拆成参数；`config` 不为空时写进一个配置文件，用 --config 指给它。
    fn parsed(config: &str, line: &str) -> Result<(Options, Settings), String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), config).unwrap();
        let flag = (!config.is_empty()).then(|| format!("--config={}", file.path().display()));
        parse(flag.into_iter().chain(line.split_whitespace().map(str::to_owned)))
    }

    fn holds(config: &str, line: &str, check: impl Fn(&Options, &Settings) -> bool) {
        let (options, settings) = parsed(config, line).unwrap();
        assert!(check(&options, &settings), "{config:?} {line:?}");
    }

    fn refused(config: &str, line: &str, said: &str) {
        let refusal = parsed(config, line).unwrap_err();
        assert!(refusal.contains(said) && refusal.ends_with("; refusing to start."), "{refusal}");
    }

    fn example_options() -> impl Iterator<Item = &'static str> {
        EXAMPLE
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .filter(|option| option.starts_with(|c: char| c.is_ascii_lowercase()))
    }

    #[test]
    fn the_config_file_comes_first_and_the_command_line_takes_precedence() {
        let text =
            "port = 4443\ncache-dir = \"/c\"\nenable-h3 = true\nquiet = 2\nmax_connections = 77";
        let read = |line| {
            let (o, s) = parsed(text, line).unwrap();
            (s.port, o.cache_dir, o.enable_h3, o.quiet, s.max_connections())
        };
        assert_eq!(read(""), (4443, "/c".into(), true, 2, 77));
        assert_eq!(read("-p55 --enable-h3=false --cache-dir=d"), (55, "d".into(), false, 2, 77));
        // 打洞时 port 说的是本机这一头的端口
        let punched = |text, line| {
            let (o, s) = parsed(text, line).unwrap();
            (o.nat().unwrap().local_port, s.port)
        };
        assert_eq!(punched("nat-punch = true\nport = 4443", ""), (4443, 0));
        assert_eq!(punched("port = 4443", "--nat-punch --port=5555"), (5555, 0));
        holds("limit-connections = 200\nlimit-upload = 5000000", "--limit-upload=0", |o, _| {
            o.limits_set() == [("--limit-connections", 200)]
        });
        parsed("image-proxy-port = 9050", "--image-proxy-host=10.0.0.1").unwrap();

        for (text, reason) in [
            ("cach-dir = \"cache\"", "(cach-dir: unknown setting)"),
            ("port = \"https\"", "(port: invalid value)"),
            ("dscp = 64", "(dscp: invalid value)"),
            ("host = \"example.org\"", "(host: invalid value)"),
            ("cache-dir = \"\"", "(cache-dir: invalid value)"),
            ("enable-h3 = 1", "(enable-h3: invalid value)"),
            ("disable-bwm = \"yes\"", "(disable-bwm: invalid value)"),
            ("port = [4443]", "(port has to be a string, an integer or true/false)"),
            ("port = 4443\nenable-h3\n", "(line 2: "),
            ("port = 1\nport = 2\n", "(line 2: "),
            ("config = \"other.toml\"", "(config: unknown setting)"),
            ("nat-probe = true", "(nat-probe: unknown setting)"),
            ("nat-stun-servers = \",\"", "(nat-stun-servers: invalid value)"),
            ("image-proxy-type = \"socks\"", "--image-proxy-type cannot be used (it needs"),
            ("nat-punch = true\nnat-stun-servers = \"a\"", "--nat-stun-servers cannot be used"),
        ] {
            refused(text, "", reason);
        }
        refused("port = \"https\"", "--port=4443", "(port: invalid value)");
        // 读不懂的值不照抄进报错：里面可能有代理的密码
        let refusal = parsed("proxy = socks5://user:hunter2@127.0.0.1:1080", "").unwrap_err();
        assert!(refusal.contains("(line 1: ") && !refusal.contains("hunter2"), "{refusal}");
        // 最后一个 --config 算数：parsed 给的那个在前头
        for missing in ["--Config=/no/such/dir/hath-rs.toml", "--config"] {
            refused("port = 4443", missing, "No such file");
        }
    }

    #[test]
    fn the_example_config_shows_every_option_on_the_help_page() {
        // 全都注释着：同什么都没写一样
        let ((opts, s), (defaults, _)) = (parsed(EXAMPLE, "").unwrap(), parsed("", "").unwrap());
        assert_eq!(opts, Options { config: opts.config.clone(), ..defaults });
        assert_eq!((s.port, s.max_connections()), (0, Settings::default().max_connections()));
        // 去掉注释就能用（disable-ip-origin-check 不能同限额一起用，单拿出来）
        let (unchecked, together): (Vec<_>, Vec<_>) =
            example_options().partition(|o| o.starts_with("disable-ip-origin-check"));
        assert!(parsed(unchecked[0], "").unwrap().1.disable_ip_origin_check);
        let (opts, settings) = parsed(&together.join("\n"), "").unwrap();
        assert_eq!((opts.limits_set().len(), opts.interface), (4, Some("eth1")));
        assert_eq!(opts.image_proxy().as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(settings.disable_bwm && settings.verify_cache);
        assert_eq!(opts.nat().unwrap().local_port, 4443);

        let name_of = |w: &'static str| {
            &w[..w.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).unwrap_or(w.len())]
        };
        let listed: BTreeSet<&str> = HELP
            .lines()
            .filter_map(|l| l.strip_prefix("  --"))
            .map(name_of)
            .filter(|n| !["config", "help", "nat-probe", "version"].contains(n))
            .collect();
        let shown: BTreeSet<&str> = example_options().map(name_of).collect();
        assert_eq!((&shown, example_options().count()), (&listed, listed.len()));
        let lines: Vec<&str> = EXAMPLE.lines().collect();
        for pair in lines.windows(2) {
            if pair[1].starts_with('#') && example_options().any(|o| o == &pair[1][1..]) {
                assert!(pair[0].starts_with("# 可选"), "{} is not explained", pair[1]);
            }
        }
    }

    #[test]
    fn command_lines_that_are_taken() {
        // hath-rust 的写法：-p、值单独作一个参数、-qq
        holds("", "-p 4443 --cache-dir /c --max-connection 77 --proxy socks5://h:1 -qq", |o, s| {
            (s.port, s.max_connections(), o.quiet, o.cache_dir.as_path())
                == (4443, 77, 2, Path::new("/c"))
                && o.image_proxy().unwrap() == "socks5://h:1"
        });
        holds("", "-p4443 --Data-Dir=/d --max_connections=77", |o, s| {
            (s.port, s.max_connections(), o.data_dir.as_path()) == (4443, 77, Path::new("/d"))
        });
        holds("", "-p=4443 --log-dir=/l --disable-logging --disable-server-header", |o, s| {
            (s.port, o.log_dir.as_path(), s.disable_logging, o.disable_server_header)
                == (4443, Path::new("/l"), true, true)
        });
        parsed("", "--data-dir=. --cache-dir=. --temp-dir=. --download-dir=. --log-dir=.").unwrap();
        // 开关：点名就是开，后写的算数
        holds("", "", |o, s| !(o.enable_h3 || s.disable_bwm || o.sni_strict || o.rescan_cache));
        holds("", "--enable-h3 --disable-bwm=true --sni-strict --rescan-cache", |o, s| {
            o.enable_h3 && s.disable_bwm && o.sni_strict && o.rescan_cache
        });
        holds("", "--enable-h3 --enable_h3=false --disable-bwm --disable-bwm=false", |o, s| {
            !o.enable_h3 && !s.disable_bwm
        });
        holds("", "--rescan_cache=false --force_background_scan=true", |o, _| {
            !o.rescan_cache && o.force_background_scan
        });
        for (quiet, said) in [("", 0), ("--quiet", 1), ("--quiet=2", 2), ("-q", 1), ("-qqq", 3)] {
            holds("", quiet, |o, _| o.quiet == said);
        }
        let plain = parsed("", "").unwrap().0;
        holds("", "--use_less_memory --flush-logs --flush_log=x --silentstart", |o, _| *o == plain);

        let proxy = |line| parsed("", line).unwrap().0.image_proxy();
        assert_eq!(proxy(""), None);
        assert_eq!(proxy("--image-proxy-host=Proxy.Local").unwrap(), "socks5h://proxy.local:1080");
        assert_eq!(proxy("--image-proxy-host=h --image-proxy-type=http").unwrap(), "http://h:8080");
        let socks = "--image-proxy-host=h --image-proxy-type=socks --image-proxy-port=9050";
        assert_eq!(proxy(socks).unwrap(), "socks5h://h:9050");
        let both = "--proxy=socks5://U:P@H:1 --image-proxy-host=h";
        assert_eq!(proxy(both).unwrap(), "socks5://U:P@H:1");
        parsed("", "--image-proxy-type=socks --proxy=socks5://h:1").unwrap();

        let line = "--limit-connections=200 --Limit_Connections_Per_Address=8 --limit-upload=5000000 --limit-upload-per-connection=1000000";
        let (o, s) = parsed("", line).unwrap();
        assert_eq!((o.limits.connections, o.limits.connections_per_address), (200, 8));
        assert_eq!((o.limits.upload, o.limits.upload_per_connection), (5_000_000, 1_000_000));
        assert_eq!(s.max_connections(), Settings::default().max_connections());
        holds("", "", |o, _| o.limits_set().is_empty());
        holds("limit-upload = 100", "--limit-upload=0 --disable-ip-origin-check", |o, s| {
            o.limits_set().is_empty() && s.disable_ip_origin_check
        });

        holds("", "--nat-probe --nat-forward", |o, _| {
            o.nat_probe && o.nat_forward && o.nat().is_none()
        });
        holds("", "--NAT_Probe=false --nat_forward=false", |o, _| !o.nat_probe && !o.nat_forward);
        let line = "--host=192.0.2.7 --interface=eth1 --nat-stun-servers=a --nat-keepalive-host=k --nat-notify-command=/bin/true --dscp=10";
        let (o, _) = parsed("", line).unwrap();
        let (hole, host) = (o.hole(), Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!((hole.local_address, hole.interface, hole.local_port), (host, Some("eth1"), 0));
        assert_eq!(
            (hole.dscp, hole.stun_servers, hole.keepalive_host),
            (10, vec!["a".into()], "k".into())
        );
        let local =
            Local { address: Some(host), interface: Some("eth1"), dscp: 10, ..Local::default() };
        assert_eq!(o.local(), local);
        assert_eq!(o.forward(Protocol::Udp, 4443).local_address, host);
        assert_eq!(o.nat_notify_command, Some("/bin/true".into()));
        holds("nat-stun-servers = \"a, b:3479,\"", "--nat-punch --port=4443", |o, s| {
            let hole = o.nat().unwrap();
            (hole.local_port, hole.stun_servers, s.port)
                == (4443, vec!["a".into(), "b:3479".into()], 0)
        });
        holds("", "", |o, _| o.local() == Local::default() && o.worker_threads.is_none());
        holds("", "--host=0.0.0.0 --nat-punch --interface=", |o, _| {
            o.local() == Local::default() && o.nat().unwrap().local_address == Ipv4Addr::UNSPECIFIED
        });
        holds("", "--dscp=63 --worker-threads=1024", |o, _| {
            o.dscp == 63 && o.worker_threads.map(NonZeroU16::get) == Some(1024)
        });

        // 不说就问 Google 的两台；取文件和打洞问的是同样的服务器
        let asked = |text: &str, line| {
            let (o, _) = parsed(text, line).unwrap();
            assert_eq!(o.local().dns, o.hole().dns);
            o.local().dns
        };
        assert_eq!(asked("", ""), Dns::parse("8.8.8.8,8.8.4.4").unwrap());
        assert_eq!(
            asked("dns = \"1.1.1.1, 9.9.9.9:5353\"", ""),
            Dns::parse("1.1.1.1,9.9.9.9:5353").unwrap()
        );
        assert_eq!(asked("dns = \"1.1.1.1\"", "--DNS=system"), Dns::System);

        let access = |text: &str, line| parsed(text, line).unwrap().0.metrics_access();
        assert!(matches!(access("", ""), MetricsAccess::Nobody));
        assert!(matches!(access("", "--enable-metrics"), MetricsAccess::OwnNetwork));
        let token = format!("enable-metrics = true\nmetrics-token = \"{TOKEN}\"");
        assert!(matches!(access(&token, ""), MetricsAccess::Token(t) if t == TOKEN));
    }

    #[test]
    fn command_lines_that_are_refused() {
        for (line, said) in [
            ("stray --port=4443", "stray cannot be used (not an option)"),
            ("--port=4443 -", "- cannot be used (not an option)"),
            ("--enable-h3 false", "false cannot be used (not an option)"),
            ("--no-such-option=1", "--no-such-option=1 cannot be used (unknown setting)"),
            ("--throttle-bytes=abc", "--throttle-bytes=abc cannot be used (invalid value)"),
            ("--quiet=loud", "--quiet=loud cannot be used (invalid value)"),
            ("--image-proxy-type=ftp", "--image-proxy-type=ftp cannot be used (invalid value)"),
            ("--rpc-server-ip=example.org", "--rpc-server-ip=example.org cannot be used (invalid"),
            ("--port --enable-h3", "--port cannot be used (invalid value)"),
            ("-p --enable-h3", "-p cannot be used (invalid value)"),
            ("-p=https", "-p=https cannot be used (invalid value)"),
            ("--nat-probe=maybe", "--nat-probe=maybe cannot be used (invalid value)"),
            ("--image-proxy-port=9050", "--image-proxy-port cannot be used (it needs --image"),
            ("--nat-punch --nat-stun-servers=a", "--nat-stun-servers cannot be used (--nat-punch"),
            ("--nat-stun-servers=a --nat-punch", "--nat-stun-servers cannot be used (--nat-punch"),
            ("--nat-punch --nat-stun-servers=,", "--nat-stun-servers=, cannot be used (invalid"),
            ("--metrics-token=0123456789abcdef", "--metrics-token cannot be used (it needs"),
            ("--enable-metrics=false --metrics-token=0123456789abcdef", "--metrics-token cannot"),
        ] {
            assert!(parsed("", line).unwrap_err().starts_with(said), "{line}");
        }
        let wrong = [
            "--enable-h3=yes --disable-bwm=1 --enable-h3=TRUE --disable-bwm=on --enable-h3=",
            "--data-dir= --cache-dir= --temp-dir= --download-dir= --log-dir= --host --dscp",
            "--limit-connections --limit-upload=5M --limit-upload=-1 --host=:: --host=example.org",
            "--worker-threads=0 --worker-threads=many --worker-threads=1025 --worker-threads=65536",
            "--worker-threads --dscp=64 --dscp=af11 --image-proxy-port=x --sni-strict=1",
            "--enable-metrics=on --rescan-cache=no --nat-forward=2 --nat-punch=yes",
            "--dns --dns= --dns=dns.google --dns=1.1.1.1,x --dns=1.1.1.1:0",
            "--force-background-scan=0 --disable-server-header=y --limit-upload-per-connection=x",
        ];
        for wrong in wrong.iter().flat_map(|line| line.split(' ')) {
            refused("", wrong, &format!("{wrong} cannot be used (invalid value)"));
        }
        // 限额对服务器不管用，--disable-ip-origin-check 让谁都算服务器
        for limit in ["connections", "connections-per-address", "upload", "upload-per-connection"] {
            let said = format!("--limit-{limit} cannot be used (with --disable-ip-origin-check");
            refused(&format!("limit-{limit} = 100"), "--disable-ip-origin-check", &said);
        }
        refused(
            "",
            "--disable-ip-origin-check --limit-upload=1",
            "every address counts as the H@H",
        );
        // 口令不合格时不照抄进报错
        let unfit = "--metrics-token cannot be used (it has to be at least 16 characters, all of them visible ASCII)";
        for bad in ["fifteen-letters", "口令口令口令口令口令口令"] {
            let refusal =
                parsed("", &format!("--enable-metrics --metrics-token={bad}")).unwrap_err();
            assert!(refusal.starts_with(unfit) && !refusal.contains(bad), "{refusal}");
            let text = format!("enable-metrics = true\nmetrics-token = \"{bad}\"");
            refused(&text, "", unfit);
        }
        for valueless in ["--metrics-token", "--metrics-token="] {
            refused("", &format!("--enable-metrics {valueless}"), unfit);
        }
        let stranded = "--metrics-token cannot be used (it needs --enable-metrics as well)";
        refused(&format!("metrics-token = \"{TOKEN}\""), "", stranded);
        refused("", &format!("--metrics-token={TOKEN}"), stranded);
        refused("nat-punch = true", "--nat-stun-servers=a", "two servers to see how the NAT maps)");
    }
}
