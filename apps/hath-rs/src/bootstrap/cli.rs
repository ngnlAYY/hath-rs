//! CLI and TOML option parsing (--key=value, --flag == --flag=true).

use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    Socks,
    Http,
}

/// The config file as it was last read, and the command line it was read for: what it takes to
/// read the options again when the file changes while the client runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    path: String,
    args: Vec<String>,
    entries: Vec<(String, String)>,
}

impl Written {
    pub(super) fn path(&self) -> &str {
        &self.path
    }

    /// Takes what the file holds now. When that is what it held when it was last read, the
    /// answer is `None`; otherwise it is the options as they come out of the file and the command
    /// line now, and the names of the options other than the limits that the file changed.
    /// A file that cannot be used is an error, and what was last read stays.
    pub(super) fn reread(
        &mut self,
        text: io::Result<String>,
    ) -> Result<Option<(Options, Vec<String>)>, String> {
        let flag = format!("--config={}", self.path);
        let entries = text
            .map_err(|error| error.to_string())
            .and_then(|text| config::parse(&text))
            .map_err(|reason| refusal(&flag, &reason))?;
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

#[derive(Debug, Clone, PartialEq, Eq)]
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
    image_proxy_kind: Option<ProxyKind>,
    image_proxy_port: Option<u16>,
    pub host: Option<Ipv4Addr>,
    pub interface: Option<&'static str>,
    pub dscp: u8,
    pub disable_server_header: bool,
    pub sni_strict: bool,
    pub enable_metrics: bool,
    pub metrics_token: Option<String>,
    pub enable_h3: bool,
    pub limits: LocalLimits,
    pub rescan_cache: bool,
    pub force_background_scan: bool,
    pub nat_forward: bool,
    pub nat_probe: bool,
    nat_punch: bool,
    nat_local_port: u16,
    nat_stun_servers: Vec<String>,
    nat_keepalive_host: Option<String>,
    pub nat_notify_command: Option<PathBuf>,
    pub worker_threads: Option<NonZeroU16>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config: None,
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
            limits: LocalLimits::default(),
            rescan_cache: false,
            force_background_scan: false,
            nat_forward: false,
            nat_probe: false,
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
    pub(super) fn apply(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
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
                self.image_proxy_kind = Some(match value.to_ascii_lowercase().as_str() {
                    "socks" => ProxyKind::Socks,
                    "http" => ProxyKind::Http,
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
            "dscp" => {
                self.dscp =
                    value.parse().ok().filter(|&dscp| dscp < 64).ok_or(ApplyError::Invalid)?;
            }
            "nat_forward" => self.nat_forward = typed(value)?,
            "nat_punch" => self.nat_punch = typed(value)?,
            "nat_stun_servers" => {
                let servers: Vec<String> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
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
            // Legacy options from official/hath-rust clients that are no-ops here.
            "use_less_memory" | "flush_logs" | "flush_log" | "silentstart" => {}
            _ => return Err(ApplyError::Unknown),
        }
        Ok(())
    }

    pub(super) fn image_proxy(&self) -> Option<String> {
        if self.proxy.is_some() {
            return self.proxy.clone();
        }
        let host = self.image_proxy_host.as_deref()?;
        let (scheme, default_port) = match self.image_proxy_kind.unwrap_or(ProxyKind::Socks) {
            ProxyKind::Socks => ("socks5h", 1080),
            ProxyKind::Http => ("http", 8080),
        };
        Some(format!("{scheme}://{host}:{}", self.image_proxy_port.unwrap_or(default_port)))
    }

    fn stranded_proxy_option(&self) -> Option<&'static str> {
        match (self.image_proxy_kind, self.image_proxy_port) {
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
        }
    }

    pub(super) fn nat(&self) -> Option<HoleConfig> {
        self.nat_punch.then(|| self.hole())
    }

    pub(super) fn hole(&self) -> HoleConfig {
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
        config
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
    let entries = config::read(&path).map_err(|reason| refusal(&flag, &reason))?;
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
    let mut options = Options::default();
    let mut settings = Settings::default();
    if let Some((flag, entries)) = config {
        for (key, value) in entries {
            apply(&mut options, &mut settings, key, value)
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
        let apart = match value {
            None if VALUE_APART.contains(&norm.as_str()) => {
                args.next_if(|next| !next.starts_with('-'))
            }
            _ => None,
        };
        let value = value.or_else(|| apart.map(String::as_str)).unwrap_or("true");
        let applied = match norm.as_str() {
            "nat_probe" => typed(value).map(|probe| options.nat_probe = probe),
            _ => apply(&mut options, &mut settings, key, value),
        };
        applied.map_err(|error| refusal(arg, &error.to_string()))?;
    }
    if let Some(stranded) = options.stranded_proxy_option() {
        return Err(refusal(stranded, "it needs --image-proxy-host as well"));
    }
    if let Some(reason) = options.unusable_metrics_token() {
        return Err(refusal("--metrics-token", &reason));
    }
    if options.nat_punch && options.nat_stun_servers.len() == 1 {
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
    use std::iter;

    use super::*;
    use crate::bootstrap::help::HELP;

    const EXAMPLE: &str = include_str!("../../../../ops/config/examples/hath-rs.toml");
    const MINIMAL: &str = include_str!("../../../../ops/config/examples/minimal.toml");

    fn parsed(args: &[&str]) -> (Options, Settings) {
        parse(args.iter().map(|&a| a.to_owned())).unwrap()
    }

    fn refused(args: &[&str]) -> String {
        parse(args.iter().map(|&a| a.to_owned())).unwrap_err()
    }

    fn parsed_with_config(text: &str, args: &[&str]) -> Result<(Options, Settings), String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        let config = format!("--config={}", file.path().display());
        parse(iter::once(config).chain(args.iter().map(|&a| a.to_owned())))
    }

    fn example_options() -> impl Iterator<Item = &'static str> {
        EXAMPLE
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .filter(|option| option.starts_with(|c: char| c.is_ascii_lowercase()))
    }

    #[test]
    fn config_file_precedence_and_errors() {
        let text = "port = 4443\ncache-dir = \"/var/cache/hath\"\nenable-h3 = true\nquiet = 2\nmax_connections = 77\n";
        let (opts, settings) = parsed_with_config(text, &[]).unwrap();
        assert_eq!(
            (
                settings.port,
                &opts.cache_dir,
                opts.enable_h3,
                opts.quiet,
                settings.max_connections()
            ),
            (4443, &PathBuf::from("/var/cache/hath"), true, 2, 77)
        );

        let (opts, settings) = parsed_with_config(
            text,
            &["--port=5555", "--enable-h3=false", "--cache-dir=elsewhere"],
        )
        .unwrap();
        assert_eq!(
            (
                settings.port,
                &opts.cache_dir,
                opts.enable_h3,
                opts.quiet,
                settings.max_connections()
            ),
            (5555, &PathBuf::from("elsewhere"), false, 2, 77)
        );

        let (opts, settings) = parsed_with_config("nat-punch = true\nport = 4443\n", &[]).unwrap();
        assert_eq!((opts.nat().unwrap().local_port, settings.port), (4443, 0));
        let (opts, _) =
            parsed_with_config("port = 4443\n", &["--nat-punch", "--port=5555"]).unwrap();
        assert_eq!(opts.nat().unwrap().local_port, 5555);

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
            ("config = \"other.toml\"", "(config: unknown setting)"),
        ] {
            let err = parsed_with_config(text, &[]).unwrap_err();
            assert!(
                err.starts_with("--config=")
                    && err.contains(reason)
                    && err.ends_with("refusing to start."),
                "{err}"
            );
        }
        assert!(parsed_with_config("port = \"https\"", &["--port=4443"]).is_err());
        for missing in ["--config=/no/such/dir/hath-rs.toml", "--config"] {
            assert!(refused(&[missing]).contains("No such file"), "{missing}");
        }

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "port = 4443\n").unwrap();
        let (_, settings) = parse([
            "--config=/no/such/file".to_owned(),
            format!("--Config={}", file.path().display()),
        ])
        .unwrap();
        assert_eq!(settings.port, 4443);
    }

    #[test]
    fn example_and_minimal_configs_match_help() {
        let (opts, settings) = parsed_with_config(EXAMPLE, &[]).unwrap();
        assert_eq!(opts, Options { config: opts.config.clone(), ..Options::default() });
        assert_eq!(settings.port, 0);
        assert_eq!(settings.max_connections(), Settings::default().max_connections());

        let (unchecked, together): (Vec<_>, Vec<_>) =
            example_options().partition(|o| o.starts_with("disable-ip-origin-check"));
        assert!(parsed_with_config(unchecked[0], &[]).unwrap().1.disable_ip_origin_check);
        let enabled: String = together.iter().flat_map(|&o| [o, "\n"]).collect();
        let (opts, settings) = parsed_with_config(&enabled, &[]).unwrap();
        assert_eq!(opts.limits_set().len(), 4);
        assert_eq!(opts.interface, Some("eth1"));
        assert_eq!(opts.image_proxy().as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(settings.disable_bwm && settings.verify_cache);
        assert_eq!(opts.nat().unwrap().local_port, 4443);

        let (opts, settings) = parsed_with_config(MINIMAL, &[]).unwrap();
        assert_eq!(
            opts,
            Options {
                config: opts.config.clone(),
                data_dir: PathBuf::from("/srv/hath/data"),
                cache_dir: PathBuf::from("/srv/hath/cache"),
                temp_dir: PathBuf::from("/srv/hath/tmp"),
                download_dir: PathBuf::from("/srv/hath/download"),
                log_dir: PathBuf::from("/srv/hath/log"),
                ..Options::default()
            }
        );
        assert_eq!(settings.port, 0);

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
        assert_eq!(shown, listed);
        assert_eq!(example_options().count(), shown.len());
        let lines: Vec<&str> = EXAMPLE.lines().collect();
        for pair in lines.windows(2) {
            if pair[1].starts_with('#') && example_options().any(|o| o == &pair[1][1..]) {
                assert!(pair[0].starts_with("# 可选"), "{} is not explained", pair[1]);
            }
        }
    }

    #[test]
    fn the_config_file_is_read_again_for_the_same_command_line() {
        assert!(parsed(&[]).0.config.is_none());
        assert!(parsed(&["--limit-upload=1000"]).0.config.is_none());

        let file = tempfile::NamedTempFile::new().unwrap();
        let start =
            "port = 4443\nlimit-upload = 1000\nproxy = \"socks5://user:hunter2@127.0.0.1:1080\"\n";
        std::fs::write(file.path(), start).unwrap();
        let args = [
            format!("--config={}", file.path().display()),
            "--limit-connections=50".to_owned(),
            "--port".to_owned(),
            "5555".to_owned(),
        ];
        let (opts, settings) = parse(args).unwrap();
        assert_eq!((settings.port, opts.limits_set().len()), (5555, 2));
        let mut written = opts.config.unwrap();
        assert_eq!(written.path(), file.path().to_str().unwrap());

        // 同上回读到的一样（注释、空白、键的写法不算）：没有什么可换的
        assert_eq!(written.reread(Ok(start.to_owned())), Ok(None));
        assert_eq!(written.reread(Ok(format!("# 夜里放开\n\n{start}"))), Ok(None));

        // 变了：照文件和原来的命令行再读一遍；限额以外变了的选项只报名字
        let changed = "Port = 4444\nlimit_upload = 2000\nlimit-connections = 9\nenable-h3 = true\n";
        let (again, others) = written.reread(Ok(changed.to_owned())).unwrap().unwrap();
        assert_eq!(
            again.limits,
            LocalLimits { connections: 50, upload: 2000, ..LocalLimits::default() }
        );
        assert!(again.enable_h3 && again.config.is_none());
        assert_eq!(others, ["enable-h3", "port", "proxy"]);
        assert_eq!(written.reread(Ok(changed.to_owned())), Ok(None));

        // 只动了限额：别的一个也不报
        let (again, others) =
            written.reread(Ok(changed.replace("limit_upload = 2000\n", ""))).unwrap().unwrap();
        assert_eq!((again.limits.upload, others.len()), (0, 0));

        // 用不了的文件：说明缘故（不带值、不说“不启动”），上回读到的留着
        let before = written.clone();
        for (text, reason) in [
            (Ok("proxy = socks5://user:hunter2@127.0.0.1:1080\n".to_owned()), "(line 1: "),
            (Ok("limit-upload = \"fast\"\n".to_owned()), "(limit-upload: invalid value)"),
            (Ok("limit-uplaod = 1\n".to_owned()), "(limit-uplaod: unknown setting)"),
            (Err(io::ErrorKind::PermissionDenied.into()), "(permission denied)"),
        ] {
            let failure = written.reread(text).unwrap_err();
            assert!(
                failure.starts_with("--config=")
                    && failure.contains(reason)
                    && !failure.contains("hunter2")
                    && !failure.contains("refusing to start"),
                "{failure}"
            );
            assert_eq!(written, before);
        }
        let unchecked = "limit-upload = 1\ndisable-ip-origin-check = true\n";
        let failure = written.reread(Ok(unchecked.to_owned())).unwrap_err();
        assert!(failure.starts_with("--limit-connections cannot be used (with"), "{failure}");
        assert_eq!(written, before);
    }

    #[test]
    fn argument_splitting_and_hath_rust_compat() {
        assert_eq!(split_arg("--port=4443"), Some(("port", Some("4443"))));
        assert_eq!(split_arg("--rpc-path=17/rpc?a=b"), Some(("rpc-path", Some("17/rpc?a=b"))));
        assert_eq!(split_arg("--flag"), Some(("flag", None)));
        assert_eq!(split_arg("-port=4443"), None);
        assert_eq!(split_arg("port=4443"), None);

        let (opts, settings) = parsed(&[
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
        ]);
        assert_eq!(settings.port, 4443);
        assert_eq!(opts.cache_dir, PathBuf::from("/var/cache/hath"));
        assert_eq!(settings.max_connections(), 77);
        assert!(opts.enable_h3);
        assert_eq!(opts.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert_eq!(opts.quiet, 2);

        for attached in ["-p4443", "-p=4443"] {
            assert_eq!(parsed(&[attached]).1.port, 4443, "{attached}");
        }
        for port in ["--port", "-p"] {
            assert!(
                refused(&[port, "--enable-h3"])
                    .starts_with(&format!("{port} cannot be used (invalid value)"))
            );
        }
        assert!(refused(&["-p=https"]).starts_with("-p=https cannot be used (invalid value)"));
        assert!(
            refused(&["--enable-h3", "false"]).starts_with("false cannot be used (not an option)")
        );

        let (opts, settings) =
            parsed(&["--Data-Dir=/var/lib/hath", "--port=4443", "--max_connections=77"]);
        assert_eq!(
            (&opts.data_dir, settings.port, settings.max_connections()),
            (&PathBuf::from("/var/lib/hath"), 4443, 77)
        );
    }

    #[test]
    fn invalid_cli_arguments_and_directories() {
        for (written, said) in [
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
        ] {
            for args in [[written, "--port=4443"], ["--port=4443", written]] {
                let err = refused(&args);
                assert!(err.starts_with(said) && err.ends_with("refusing to start."), "{err}");
            }
        }
        for opt in ["--data-dir", "--cache-dir", "--temp-dir", "--download-dir", "--log-dir"] {
            assert!(refused(&[&format!("{opt}=")]).contains("(invalid value)"));
            assert!(parse([format!("{opt}=.")]).is_ok());
        }
    }

    #[test]
    fn switches_and_proxies_and_limits() {
        let on = |args: &[&str]| {
            let (o, s) = parsed(args);
            (o.enable_h3, s.disable_bwm)
        };
        assert_eq!(on(&[]), (false, false));
        assert_eq!(on(&["--enable-h3", "--disable-bwm"]), (true, true));
        assert_eq!(on(&["--enable-h3=true", "--disable-bwm=true"]), (true, true));
        assert_eq!(
            on(&["--enable-h3", "--enable-h3=false", "--disable-bwm", "--disable-bwm=false"]),
            (false, false)
        );
        for wrong in ["yes", "1", "TRUE", "on", ""] {
            for sw in ["--enable-h3", "--disable-bwm"] {
                assert!(refused(&[&format!("{sw}={wrong}")]).contains("(invalid value)"));
            }
        }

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
        assert_eq!(
            proxy(&["--proxy=socks5://User:Pass@Proxy.Local:1080", "--image-proxy-host=10.0.0.1"])
                .as_deref(),
            Some("socks5://User:Pass@Proxy.Local:1080")
        );

        for (opt, arg, line) in [
            ("--image-proxy-type", "--image-proxy-type=socks", "image-proxy-type = \"socks\""),
            ("--image-proxy-port", "--image-proxy-port=9050", "image-proxy-port = 9050"),
        ] {
            let said = format!("{opt} cannot be used (it needs --image-proxy-host as well)");
            assert!(refused(&[arg]).starts_with(&said));
            assert!(parsed_with_config(line, &[]).unwrap_err().starts_with(&said));
            parsed_with_config(line, &["--image-proxy-host=10.0.0.1"]).unwrap();
            parsed(&[arg, "--image-proxy-host=10.0.0.1"]);
            parsed(&[arg, "--proxy=socks5://127.0.0.1:1080"]);
        }

        let (opts, settings) = parsed(&[
            "--limit-connections=200",
            "--Limit_Connections_Per_Address=8",
            "--limit-upload=5000000",
            "--limit-upload-per-connection=1000000",
        ]);
        assert_eq!(
            opts.limits,
            LocalLimits {
                connections: 200,
                connections_per_address: 8,
                upload: 5_000_000,
                upload_per_connection: 1_000_000
            }
        );
        assert_eq!(settings.max_connections(), Settings::default().max_connections());
        let (opts, _) = parsed_with_config(
            "limit-connections = 200\nlimit-upload = 5000000\n",
            &["--limit-upload=0"],
        )
        .unwrap();
        assert_eq!(opts.limits_set(), [("--limit-connections", 200)]);
        assert!(parsed(&[]).0.limits_set().is_empty());
        for wrong in ["--limit-connections", "--limit-upload=5M", "--limit-upload=-1"] {
            assert!(refused(&[wrong]).contains("(invalid value)"));
        }

        let unchecked = "--disable-ip-origin-check";
        for limit in [
            "limit-connections",
            "limit-connections-per-address",
            "limit-upload",
            "limit-upload-per-connection",
        ] {
            let said = format!("--{limit} cannot be used (with {unchecked} every address counts");
            let arg = format!("--{limit}=100");
            assert!(refused(&[&arg, unchecked]).starts_with(&said));
            assert!(refused(&[unchecked, &arg]).starts_with(&said));
            assert!(
                parsed_with_config(&format!("{limit} = 100"), &[unchecked])
                    .unwrap_err()
                    .starts_with(&said)
            );
            parsed(&[&format!("--{limit}=0"), unchecked]);
            parsed_with_config(&format!("{limit} = 100"), &[&format!("--{limit}=0"), unchecked])
                .unwrap();
        }
    }

    #[test]
    fn nat_and_network_and_process_options() {
        assert!(!parsed(&[]).0.nat_probe);
        assert!(parsed(&["--nat-probe"]).0.nat_probe);
        assert!(!parsed(&["--NAT_Probe=false"]).0.nat_probe);
        assert!(refused(&["--nat-probe=maybe"]).starts_with("--nat-probe=maybe cannot be used"));
        assert!(
            parsed_with_config("nat-probe = true", &[])
                .unwrap_err()
                .contains("(nat-probe: unknown setting)")
        );

        let (opts, _) = parsed(&[
            "--nat-probe",
            "--host=192.0.2.7",
            "--interface=eth1",
            "--nat-stun-servers=a.example",
            "--nat-keepalive-host=ka.example",
            "--nat-notify-command=/bin/true",
        ]);
        let hole = opts.hole();
        assert_eq!(hole.local_address, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!((hole.interface, hole.local_port), (Some("eth1"), 0));
        assert_eq!(hole.stun_servers, ["a.example"]);
        assert_eq!(hole.keepalive_host, "ka.example");
        assert_eq!(opts.nat_notify_command, Some(PathBuf::from("/bin/true")));
        assert!(opts.nat().is_none());

        let (opts, settings) = parsed(&[
            "--nat-punch",
            "--port=4443",
            "--nat-stun-servers=a.example, b.example:3479,",
        ]);
        assert_eq!(opts.nat().unwrap().local_port, 4443);
        assert_eq!(opts.nat().unwrap().stun_servers, ["a.example", "b.example:3479"]);
        assert_eq!(settings.port, 0);

        let lone = "--nat-stun-servers=a.example";
        let said = "--nat-stun-servers cannot be used (--nat-punch takes two servers to see how the NAT maps)";
        assert!(refused(&["--nat-punch", lone]).starts_with(said));
        assert!(refused(&[lone, "--nat-punch"]).starts_with(said));
        assert!(
            parsed_with_config("nat-punch = true\nnat-stun-servers = \"a.example\"", &[])
                .unwrap_err()
                .starts_with(said)
        );
        for empty in ["--nat-stun-servers=", "--nat-stun-servers=,", "--nat-stun-servers= , "] {
            assert!(
                refused(&["--nat-punch", empty])
                    .starts_with(&format!("{empty} cannot be used (invalid value)"))
            );
        }
        assert!(parsed_with_config("nat-stun-servers = \",\"", &[]).is_err());

        assert_eq!(parsed(&[]).0.local(), Local::default());
        let (opts, _) = parsed(&["--host=192.0.2.7", "--dscp=10", "--nat-punch"]);
        assert_eq!(
            opts.local(),
            Local { address: Some(Ipv4Addr::new(192, 0, 2, 7)), interface: None, dscp: 10 }
        );
        assert_eq!(opts.forward(Protocol::Udp, 4443).local_address, Ipv4Addr::new(192, 0, 2, 7));
        let (opts, _) = parsed(&["--host=0.0.0.0", "--nat-punch"]);
        assert_eq!(opts.local(), Local::default());
        assert_eq!(opts.nat().unwrap().local_address, Ipv4Addr::UNSPECIFIED);
        for wrong in ["--host=::", "--host=example.org", "--host"] {
            assert!(
                refused(&[wrong]).starts_with(&format!("{wrong} cannot be used (invalid value)"))
            );
        }

        let (opts, _) = parsed(&["--interface=eth1", "--nat-punch"]);
        assert_eq!(
            (opts.interface, opts.local().interface, opts.nat().unwrap().interface),
            (Some("eth1"), Some("eth1"), Some("eth1"))
        );
        assert_eq!(parsed(&["--interface="]).0.interface, None);

        assert_eq!(parsed(&[]).0.quiet, 0);
        assert_eq!(parsed(&["--quiet"]).0.quiet, 1);
        assert_eq!(parsed(&["--quiet=2"]).0.quiet, 2);
        assert_eq!(parsed(&["-q"]).0.quiet, 1);
        assert_eq!(parsed(&["-qqq"]).0.quiet, 3);

        let (opts, settings) =
            parsed(&["--log-dir=/var/log/hath", "--disable-logging", "--disable-server-header"]);
        assert_eq!(opts.log_dir, PathBuf::from("/var/log/hath"));
        assert!(settings.disable_logging && opts.disable_server_header);

        let threads = |a: &[&str]| parsed(a).0.worker_threads.map(NonZeroU16::get);
        assert_eq!(threads(&[]), None);
        assert_eq!(threads(&["--worker-threads=2"]), Some(2));
        assert_eq!(threads(&["--worker-threads=1024"]), Some(1024));
        for wrong in ["=0", "=-1", "=many", "=1025", "=65536", ""] {
            assert!(refused(&[&format!("--worker-threads{wrong}")]).contains("(invalid value)"));
        }

        for (arg, exp) in [("--dscp=10", 10), ("--dscp=63", 63)] {
            assert_eq!(parsed(&[arg]).0.dscp, exp);
        }
        for odd in ["--dscp=64", "--dscp=-1", "--dscp=af11", "--dscp"] {
            assert!(refused(&[odd]).contains("(invalid value)"));
        }

        assert_eq!(
            (
                parsed(&["--nat-forward"]).0.nat_forward,
                parsed(&["--nat-forward"]).0.nat().is_some()
            ),
            (true, false)
        );
        assert!(!parsed(&["--nat_forward=false"]).0.nat_forward);
        assert_eq!(
            (
                parsed(&["--nat-punch", "--nat-forward"]).0.nat_forward,
                parsed(&["--nat-punch", "--nat-forward"]).0.nat().is_some()
            ),
            (true, true)
        );
    }

    #[test]
    fn metrics_tls_cache_and_legacy_options() {
        let token = "0123456789abcdef";
        assert!(matches!(parsed(&[]).0.metrics_access(), MetricsAccess::Nobody));
        assert!(matches!(
            parsed(&["--enable-metrics"]).0.metrics_access(),
            MetricsAccess::OwnNetwork
        ));
        assert!(matches!(
            parsed(&["--enable-metrics", &format!("--metrics-token={token}")]).0.metrics_access(),
            MetricsAccess::Token(t) if t == token
        ));
        assert!(matches!(
            parsed_with_config(&format!("enable-metrics = true\nmetrics-token = \"{token}\""), &[]).unwrap().0.metrics_access(),
            MetricsAccess::Token(t) if t == token
        ));

        let stranded = "--metrics-token cannot be used (it needs --enable-metrics as well)";
        assert!(refused(&[&format!("--metrics-token={token}")]).starts_with(stranded));
        assert!(
            refused(&["--enable-metrics=false", &format!("--metrics-token={token}")])
                .starts_with(stranded)
        );
        assert!(
            parsed_with_config(&format!("metrics-token = \"{token}\""), &[])
                .unwrap_err()
                .starts_with(stranded)
        );

        let unfit = "--metrics-token cannot be used (it has to be at least 16 characters, all of them visible ASCII)";
        for bad in ["fifteen-letters", "with a space in it", "口令口令口令口令口令口令"]
        {
            let err = refused(&["--enable-metrics", &format!("--metrics-token={bad}")]);
            assert!(err.starts_with(unfit) && !err.contains(bad));
            let err = parsed_with_config(
                &format!("enable-metrics = true\nmetrics-token = \"{bad}\""),
                &[],
            )
            .unwrap_err();
            assert!(err.starts_with(unfit) && !err.contains(bad));
        }
        for valueless in ["--metrics-token", "--metrics-token="] {
            assert!(refused(&["--enable-metrics", valueless]).starts_with(unfit));
        }

        assert!(
            !parsed(&[]).0.enable_h3
                && parsed(&["--enable-h3"]).0.enable_h3
                && !parsed(&["--enable_h3=false"]).0.enable_h3
        );
        assert!(!parsed(&[]).0.sni_strict && parsed(&["--sni-strict"]).0.sni_strict);

        let (opts, _) = parsed(&["--rescan_cache=false", "--force_background_scan=true"]);
        assert!((opts.rescan_cache, opts.force_background_scan) == (false, true));
        assert!(parsed(&["--rescan-cache"]).0.rescan_cache);

        let mut opts = Options::default();
        for key in ["use_less_memory", "flush-logs", "flush_log", "silentstart"] {
            assert_eq!(opts.apply(key, "true"), Ok(()));
        }
        assert_eq!(opts, Options::default());
    }
}
