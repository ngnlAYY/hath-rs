//! 运行期设置：服务器下发的 key=value，对应官方客户端 Settings 里的同名项。

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hvfile::{HvFile, is_lower_hex};

const MAX_FILESYSTEM_BLOCKSIZE: u64 = 65536;

/// 一条设置没有被应用的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyError {
    /// 不认识的键。
    Unknown,
    /// 值无法解析。
    Invalid,
    /// 值有效，但要重启客户端才会生效。
    RestartRequired,
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown setting",
            Self::Invalid => "invalid value",
            Self::RestartRequired => "takes effect after a restart",
        })
    }
}

impl Error for ApplyError {}

/// 客户端的运行期设置。
#[derive(Debug, Clone)]
pub struct Settings {
    /// 服务器要求的最低 build；高于本客户端时不能接入网络。
    pub min_client_build: u32,
    /// 官方当前的 build；高于本客户端时提示有新版本。
    pub cur_client_build: u32,
    /// 服务器时间减去本机时间（秒）。
    pub server_time_delta: i64,
    /// 可用的 RPC 服务器；为空时使用默认域名。
    pub rpc_servers: Vec<Ipv4Addr>,
    /// RPC 服务器的端口。
    pub rpc_port: u16,
    /// RPC 请求的地址里，主机后面、各项参数前面的那一段。
    pub rpc_path: String,
    /// 服务器看到的本客户端公网地址。
    pub host: String,
    /// 监听端口；先设置的一方生效，所以命令行可以覆盖服务器的值。
    pub port: u16,
    /// 上行限速（字节每秒）。
    pub throttle_bytes: u64,
    /// 缓存大小上限。
    pub disk_limit_bytes: u64,
    /// 磁盘至少保留的空闲空间。
    pub disk_remaining_bytes: u64,
    /// 服务器分配的 static range 数量。
    pub static_range_count: u32,
    static_ranges: HashSet<u16>,
    max_connections: u64,
    /// 启动清点缓存时是否逐个文件校验 SHA-1。
    pub verify_cache: bool,
    /// 估算缓存的磁盘占用时假定的文件系统块大小。
    pub filesystem_blocksize: u64,
    /// 不限制上行速度。
    pub disable_bwm: bool,
    /// 不限制单个地址新建连接的频率。
    pub disable_flood_control: bool,
    /// 不核对来源地址，任何对端都算作 RPC 服务器。
    pub disable_ip_origin_check: bool,
    /// 发送缓存文件时不顺带校验它的内容。
    pub disable_file_verification: bool,
    /// 不限制画廊下载的速度。
    pub disable_download_bwm: bool,
    /// 不检查磁盘的剩余空间。
    pub skip_free_space_check: bool,
    /// 向外下载时接受的文件大小上限。
    pub max_allowed_filesize: u64,
    /// 画廊目录名的长度上限。
    pub max_filename_length: usize,
    /// 不把日常的日志写进文件；警告和错误照写。
    pub disable_logging: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            min_client_build: 0,
            cur_client_build: 0,
            server_time_delta: 0,
            rpc_servers: Vec::new(),
            rpc_port: 80,
            rpc_path: "16/rpc?".to_owned(),
            host: String::new(),
            port: 0,
            throttle_bytes: 0,
            disk_limit_bytes: 0,
            disk_remaining_bytes: 0,
            static_range_count: 0,
            static_ranges: HashSet::new(),
            max_connections: 0,
            verify_cache: false,
            filesystem_blocksize: 4096,
            disable_bwm: false,
            disable_flood_control: false,
            disable_ip_origin_check: false,
            disable_file_verification: false,
            disable_download_bwm: false,
            skip_free_space_check: false,
            max_allowed_filesize: 1_073_741_824,
            max_filename_length: 125,
            disable_logging: false,
        }
    }
}

impl Settings {
    /// 应用服务器下发的一条设置。键不区分大小写，连字符与下划线等价。
    pub fn apply(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        self.set(key, value, false)
    }

    /// 应用人写下的一条设置，开关只认 true/false，IPv4 列表全须有效。
    pub fn apply_strict(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        self.set(key, value, true)
    }

    fn set(&mut self, key: &str, value: &str, strict: bool) -> Result<(), ApplyError> {
        let flag = |v: &str| if strict { parse(v) } else { Ok(v == "true") };
        match setting_key(key).as_str() {
            "min_client_build" => self.min_client_build = parse(value)?,
            "cur_client_build" => self.cur_client_build = parse(value)?,
            "server_time" => {
                self.server_time_delta = parse::<i64>(value)?.saturating_sub(unix_now());
            }
            "rpc_server_port" => self.rpc_port = parse(value)?,
            "rpc_server_ip" => {
                let servers = value.split(';').map(ipv4);
                self.rpc_servers = if strict {
                    servers.collect::<Option<_>>().ok_or(ApplyError::Invalid)?
                } else {
                    servers.flatten().collect()
                };
            }
            "rpc_path" => self.rpc_path = value.to_owned(),
            "host" => self.host = value.to_owned(),
            "port" if self.port == 0 => self.port = parse(value)?,
            "port" => {}
            "throttle_bytes" => self.throttle_bytes = parse(value)?,
            "disklimit_bytes" => {
                let limit = parse(value)?;
                if limit < self.disk_limit_bytes {
                    return Err(ApplyError::RestartRequired);
                }
                self.disk_limit_bytes = limit;
            }
            "diskremaining_bytes" => self.disk_remaining_bytes = parse(value)?,
            "static_ranges" => {
                let ranges: Vec<u16> = value.split(';').filter_map(parse_static_range).collect();
                self.static_range_count = u32::try_from(ranges.len()).unwrap_or(u32::MAX);
                self.static_ranges = ranges.into_iter().collect();
            }
            "static_range_count" => self.static_range_count = parse(value)?,
            "max_connections" | "max_connection" => self.max_connections = parse(value)?,
            "verify_cache" => self.verify_cache = flag(value)?,
            "filesystem_blocksize" => {
                let size = parse(value)?;
                if size > MAX_FILESYSTEM_BLOCKSIZE {
                    return Err(ApplyError::Invalid);
                }
                self.filesystem_blocksize = size;
            }
            "disable_bwm" => {
                self.disable_bwm = flag(value)?;
                self.disable_download_bwm = self.disable_bwm;
            }
            "disable_download_bwm" => self.disable_download_bwm = flag(value)?,
            "skip_free_space_check" => self.skip_free_space_check = flag(value)?,
            "max_allowed_filesize" => self.max_allowed_filesize = parse(value)?,
            "max_filename_length" => self.max_filename_length = parse(value)?,
            "disable_flood_control" => self.disable_flood_control = flag(value)?,
            "disable_ip_origin_check" => self.disable_ip_origin_check = flag(value)?,
            "disable_file_verification" => self.disable_file_verification = flag(value)?,
            "disable_logging" => self.disable_logging = flag(value)?,
            _ => return Err(ApplyError::Unknown),
        }
        Ok(())
    }

    /// 逐行应用服务器下发的 key=value，忽略没有等号的行，返回未应用的行和原因。
    pub fn update<'a>(
        &mut self,
        lines: impl IntoIterator<Item = &'a str>,
    ) -> Vec<(&'a str, ApplyError)> {
        let mut rejected = Vec::new();
        for line in lines {
            if let Some((key, value)) = line.split_once('=')
                && let Err(error) = self.apply(key, value)
            {
                rejected.push((line, error));
            }
        }
        rejected
    }

    /// 服务器时间（Unix 秒）：本机时钟加上测得的偏差。
    pub fn server_time(&self) -> i64 {
        unix_now().saturating_add(self.server_time_delta)
    }

    /// 同时允许的入站连接数。
    pub fn max_connections(&self) -> u64 {
        if self.max_connections > 0 {
            self.max_connections
        } else {
            20 + (self.throttle_bytes / 10_000).min(480)
        }
    }

    /// 来自 ip 的连接是不是 RPC 服务器发起的。
    pub fn is_rpc_server(&self, ip: Ipv4Addr) -> bool {
        self.disable_ip_origin_check || self.rpc_servers.contains(&ip)
    }

    /// 服务器看到的本客户端公网地址；不是 IPv4 地址时是 None。
    pub fn host_address(&self) -> Option<Ipv4Addr> {
        ipv4(&self.host)
    }

    /// 文件是否落在分配给本客户端的 static range 内。
    pub fn is_static_range(&self, file: &HvFile) -> bool {
        self.has_static_range(file.static_range())
    }

    /// 这个 static range 是否分配给了本客户端。
    pub fn has_static_range(&self, range: u16) -> bool {
        self.static_ranges.contains(&range)
    }
}

/// 设置名的规范形式：小写，连字符换成下划线。
pub fn setting_key(key: &str) -> String {
    key.chars().map(|c| if c == '-' { '_' } else { c.to_ascii_lowercase() }).collect()
}

/// 本机的 Unix 时间（秒）。
pub fn unix_now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX)
}

fn ipv4(value: &str) -> Option<Ipv4Addr> {
    value.strip_prefix("::ffff:").unwrap_or(value).parse().ok()
}

fn parse<T: FromStr>(value: &str) -> Result<T, ApplyError> {
    value.parse().map_err(|_| ApplyError::Invalid)
}

fn parse_static_range(s: &str) -> Option<u16> {
    if s.len() != 4 || !is_lower_hex(s) {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_time_and_overflow_bounds() {
        let mut s = Settings::default();
        let server_now = unix_now() + 1000;
        s.apply("server_time", &server_now.to_string()).unwrap();
        assert!((999..=1001).contains(&s.server_time_delta));
        assert!((server_now..=server_now + 2).contains(&s.server_time()));

        s.apply("server_time", &i64::MIN.to_string()).unwrap();
        assert_eq!(s.server_time_delta, i64::MIN);
        assert!(s.server_time() < 0);
        s.apply("server_time", &i64::MAX.to_string()).unwrap();
        assert_eq!(s.server_time(), i64::MAX);
    }

    #[test]
    fn rpc_servers_host_and_origin_check() {
        let ip = |v: &str| v.parse::<Ipv4Addr>().unwrap();
        let mut s = Settings::default();
        s.apply("rpc_server_ip", "1.2.3.4;::ffff:5.6.7.8;bogus;;2001:db8::1").unwrap();
        assert_eq!(s.rpc_servers, [ip("1.2.3.4"), ip("5.6.7.8")]);
        assert!(s.is_rpc_server(ip("1.2.3.4")));
        assert!(!s.is_rpc_server(ip("1.2.3.5")));

        s.apply("disable-ip-origin-check", "true").unwrap();
        assert!(s.is_rpc_server(ip("1.2.3.5")));

        s.apply_strict("rpc-server-ip", "1.2.3.4;::ffff:5.6.7.8").unwrap();
        for wrong in ["bogus", "", "1.2.3.4;bogus", "1.2.3.4;", "2001:db8::1", "rpc.example.org"] {
            assert_eq!(s.apply_strict("rpc-server-ip", wrong), Err(ApplyError::Invalid), "{wrong}");
        }
        assert_eq!(s.rpc_servers, [ip("1.2.3.4"), ip("5.6.7.8")]);

        assert_eq!(s.host_address(), None);
        for (host, addr) in [
            ("203.0.113.7", Some(ip("203.0.113.7"))),
            ("::ffff:203.0.113.7", Some(ip("203.0.113.7"))),
            ("2001:db8::1", None),
        ] {
            s.apply("host", host).unwrap();
            assert_eq!(s.host_address(), addr, "{host}");
        }
    }

    #[test]
    fn flags_limits_update_and_errors() {
        let mut s = Settings::default();
        assert_eq!(s.filesystem_blocksize, 4096);
        assert_eq!(s.apply("filesystem_blocksize", "65536"), Ok(()));
        assert_eq!(s.apply("filesystem_blocksize", "65537"), Err(ApplyError::Invalid));
        assert_eq!(s.filesystem_blocksize, 65536);

        for (value, on) in
            [("true", true), ("false", false), ("TRUE", false), ("1", false), ("", false)]
        {
            s.apply("disable_bwm", "true").unwrap();
            assert_eq!(s.apply("disable_bwm", value), Ok(()));
            assert_eq!(s.disable_bwm, on);
        }
        let flags = "disable-bwm verify_cache disable_download_bwm skip_free_space_check \
            disable_flood_control disable_ip_origin_check disable_file_verification disable_logging";
        for (key, wrong) in
            flags.split_whitespace().flat_map(|k| ["TRUE", "1", "yes", ""].map(|w| (k, w)))
        {
            assert_eq!(s.apply_strict(key, wrong), Err(ApplyError::Invalid), "{key}={wrong}");
        }
        let numbers = "min_client_build cur_client_build server_time rpc_server_port port \
            throttle_bytes disklimit_bytes diskremaining_bytes static_range_count max_connections \
            max_connection filesystem_blocksize max_allowed_filesize max_filename_length";
        for key in numbers.split_whitespace() {
            assert_eq!(s.apply(key, "x"), Err(ApplyError::Invalid), "{key}");
        }
        s.apply_strict("disable-bwm", "true").unwrap();
        assert!(s.disable_bwm && s.disable_download_bwm);
        s.apply_strict("disable-bwm", "false").unwrap();
        assert!(!s.disable_bwm);

        for (k, v) in [
            ("min_client_build", "181"),
            ("cur_client_build", "182"),
            ("rpc_server_port", "8443"),
            ("disable_download_bwm", "true"),
            ("skip_free_space_check", "true"),
            ("max_allowed_filesize", "999"),
            ("max_filename_length", "80"),
            ("disable_flood_control", "true"),
            ("disable_file_verification", "true"),
            ("disable_logging", "true"),
            ("max_connections", "77"),
        ] {
            s.apply_strict(k, v).unwrap();
        }
        assert_eq!(
            (s.min_client_build, s.cur_client_build, s.rpc_port, s.max_connections()),
            (181, 182, 8443, 77)
        );
        assert!(
            s.disable_download_bwm
                && s.skip_free_space_check
                && s.disable_flood_control
                && s.disable_file_verification
                && s.disable_logging
        );
        assert_eq!((s.max_allowed_filesize, s.max_filename_length), (999, 80));

        let rejected = s.update([
            "Throttle-Bytes=50000",
            "no equals sign",
            "bogus=1",
            "port=abc",
            "rpc_path=17/rpc?x=1",
        ]);
        assert_eq!(s.throttle_bytes, 50000);
        assert_eq!(s.rpc_path, "17/rpc?x=1");
        assert_eq!(rejected, [("bogus=1", ApplyError::Unknown), ("port=abc", ApplyError::Invalid)]);

        for (err, msg) in [
            (ApplyError::Unknown, "unknown setting"),
            (ApplyError::Invalid, "invalid value"),
            (ApplyError::RestartRequired, "takes effect after a restart"),
        ] {
            assert_eq!(err.to_string(), msg);
        }
    }
}
