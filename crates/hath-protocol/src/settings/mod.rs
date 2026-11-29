//! 运行期设置：服务器下发的 key=value，对应官方客户端 Settings 里的同名项。

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hvfile::{HvFile, is_lower_hex};

/// 官方客户端认为合理的文件系统块大小上限。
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

/// 客户端的运行期设置。初值是官方客户端的默认值，之后照服务器下发的和命令行给的改。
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
    /// 手动指定的连接数上限；0 表示按限速推算。
    max_connections: u64,
    /// 启动清点缓存时是否逐个文件校验 SHA-1。
    pub verify_cache: bool,
    /// 估算缓存的磁盘占用时假定的文件系统块大小。
    pub filesystem_blocksize: u64,
    /// 不限制上行速度。
    pub disable_bwm: bool,
    /// 不限制单个地址新建连接的频率。
    pub disable_flood_control: bool,
    /// 不核对来源地址，任何对端都算作 RPC 服务器。来源地址会被转发改写时（例如 Docker 的
    /// 端口映射）需要打开。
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
    /// 应用服务器下发的一条设置。键不区分大小写，连字符与下划线等价。与官方客户端一样，开关
    /// 不是 true 就算 false，RPC 服务器的地址里读不懂的跳过。
    pub fn apply(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        self.set(key, value, false)
    }

    /// 应用人写下的一条设置，命令行上的或者配置文件里的。与 apply 不同的是写错了的不收：开关
    /// 只认 true 和 false，RPC 服务器的地址个个都得读得懂。
    pub fn apply_strict(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        self.set(key, value, true)
    }

    /// 应用一条设置；strict 是说写错了的值不收。
    fn set(&mut self, key: &str, value: &str, strict: bool) -> Result<(), ApplyError> {
        let flag = |value: &str| if strict { parse(value) } else { Ok(value == "true") };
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
                    // 跳过写错的，剩下的不够用时客户端就改按域名去找服务器了
                    servers.collect::<Option<_>>().ok_or(ApplyError::Invalid)?
                } else {
                    servers.flatten().collect()
                };
            }
            "rpc_path" => self.rpc_path = value.to_owned(),
            "host" => self.host = value.to_owned(),
            "port" => {
                if self.port == 0 {
                    self.port = parse(value)?;
                }
            }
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
            // 后一个是 hath-rust 的写法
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
                // 与官方客户端一样，上行不限速时下载也不限速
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

    /// 逐行应用服务器下发的 key=value，忽略没有等号的行。
    /// 返回没有被应用的行和原因，由调用方记录。
    pub fn update<'a>(
        &mut self,
        lines: impl IntoIterator<Item = &'a str>,
    ) -> Vec<(&'a str, ApplyError)> {
        let mut rejected = Vec::new();
        for line in lines {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if let Err(error) = self.apply(key, value) {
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

    /// 服务器看到的本客户端公网地址；它还没有说，或者说的不是 IPv4 地址时是 None。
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
    key.to_ascii_lowercase().replace('-', "_")
}

/// 本机的 Unix 时间（秒）。
pub fn unix_now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX)
}

/// 服务器给的 IPv4 地址。它有时写成 ::ffff:1.2.3.4 的样子，官方客户端也认。H@H 只走 IPv4，
/// 别的地址用不上。
fn ipv4(value: &str) -> Option<Ipv4Addr> {
    value.strip_prefix("::ffff:").unwrap_or(value).parse().ok()
}

fn parse<T: FromStr>(value: &str) -> Result<T, ApplyError> {
    value.parse().map_err(|_| ApplyError::Invalid)
}

/// static range 是 4 位小写十六进制；其他形式的条目忽略。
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
    fn server_time_follows_the_server_clock() {
        let mut settings = Settings::default();
        let server_now = unix_now() + 1000;
        settings.apply("server_time", &server_now.to_string()).unwrap();
        assert!((999..=1001).contains(&settings.server_time_delta));
        assert!((server_now..=server_now + 2).contains(&settings.server_time()));
    }

    #[test]
    fn an_absurd_server_time_does_not_overflow() {
        let mut settings = Settings::default();
        settings.apply("server_time", &i64::MIN.to_string()).unwrap();
        assert_eq!(settings.server_time_delta, i64::MIN);
        assert!(settings.server_time() < 0);

        settings.apply("server_time", &i64::MAX.to_string()).unwrap();
        assert_eq!(settings.server_time(), i64::MAX);
    }

    #[test]
    fn rpc_servers_are_ipv4_addresses_and_the_rest_is_skipped() {
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "1.2.3.4;::ffff:5.6.7.8;bogus;;2001:db8::1").unwrap();
        assert_eq!(settings.rpc_servers, [Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)]);
    }

    #[test]
    fn rpc_servers_written_by_hand_all_have_to_be_ipv4_addresses() {
        let mut settings = Settings::default();
        settings.apply_strict("rpc-server-ip", "1.2.3.4;::ffff:5.6.7.8").unwrap();
        let written = [Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)];
        assert_eq!(settings.rpc_servers, written);

        for wrong in ["bogus", "", "1.2.3.4;bogus", "1.2.3.4;", "2001:db8::1", "rpc.example.org"] {
            let refused = settings.apply_strict("rpc-server-ip", wrong);
            assert_eq!(refused, Err(ApplyError::Invalid), "{wrong}");
        }
        // 写错的那几回什么也没有改
        assert_eq!(settings.rpc_servers, written);
    }

    #[test]
    fn the_host_is_an_ipv4_address_however_the_server_writes_it() {
        let mut settings = Settings::default();
        assert_eq!(settings.host_address(), None);
        for (host, address) in [
            ("203.0.113.7", Some(Ipv4Addr::new(203, 0, 113, 7))),
            ("::ffff:203.0.113.7", Some(Ipv4Addr::new(203, 0, 113, 7))),
            ("2001:db8::1", None),
        ] {
            settings.apply("host", host).unwrap();
            assert_eq!(settings.host_address(), address, "{host}");
        }
    }

    #[test]
    fn rpc_servers_are_recognised_by_address() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "1.2.3.4").unwrap();
        assert!(settings.is_rpc_server(ip("1.2.3.4")));
        assert!(!settings.is_rpc_server(ip("1.2.3.5")));

        settings.apply("disable-ip-origin-check", "true").unwrap();
        assert!(settings.is_rpc_server(ip("1.2.3.5")));
    }

    #[test]
    fn filesystem_blocksize_must_be_sane() {
        let mut settings = Settings::default();
        assert_eq!(settings.filesystem_blocksize, 4096);
        assert_eq!(settings.apply("filesystem_blocksize", "65536"), Ok(()));
        assert_eq!(settings.apply("filesystem_blocksize", "65537"), Err(ApplyError::Invalid));
        assert_eq!(settings.filesystem_blocksize, 65536);
    }

    #[test]
    fn a_switch_from_the_server_is_off_unless_true_but_a_written_one_is_true_or_false() {
        let mut settings = Settings::default();
        for (value, on) in
            [("true", true), ("false", false), ("TRUE", false), ("1", false), ("", false)]
        {
            settings.apply("disable_bwm", "true").unwrap();
            assert_eq!(settings.apply("disable_bwm", value), Ok(()), "{value}");
            assert_eq!(settings.disable_bwm, on, "{value}");
        }

        for wrong in ["TRUE", "1", "yes", ""] {
            assert_eq!(settings.apply_strict("disable-bwm", wrong), Err(ApplyError::Invalid));
            assert_eq!(settings.apply_strict("verify_cache", wrong), Err(ApplyError::Invalid));
        }
        assert!(!settings.disable_bwm && !settings.verify_cache);
        settings.apply_strict("disable-bwm", "true").unwrap();
        assert!(settings.disable_bwm && settings.disable_download_bwm);
        settings.apply_strict("disable-bwm", "false").unwrap();
        assert!(!settings.disable_bwm);

        // 别的设置两边是一样的
        settings.apply_strict("max_connections", "77").unwrap();
        assert_eq!(settings.max_connections(), 77);
        assert_eq!(settings.apply_strict("max_connections", "many"), Err(ApplyError::Invalid));
        assert_eq!(settings.apply_strict("no_such_setting", "1"), Err(ApplyError::Unknown));
    }

    #[test]
    fn update_reports_lines_that_were_not_applied() {
        let mut settings = Settings::default();
        let rejected = settings.update([
            "Throttle-Bytes=50000",
            "no equals sign",
            "bogus=1",
            "port=abc",
            "rpc_path=17/rpc?x=1",
        ]);
        assert_eq!(settings.throttle_bytes, 50000);
        assert_eq!(settings.rpc_path, "17/rpc?x=1");
        assert_eq!(rejected, [("bogus=1", ApplyError::Unknown), ("port=abc", ApplyError::Invalid)]);
    }
}
