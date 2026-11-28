//! 命令行。沿用官方客户端的写法：--key=value，--flag 等同于 --flag=true。

use std::path::PathBuf;

use hath_protocol::settings::{ApplyError, Settings, setting_key};
use tracing::warn;

pub const HELP: &str = "\
Usage: hath-rs [--option=value]...

Options:
  --data-dir=DIR  Directory that holds client_login (default: data)
  --help          Show this help

The client ID and key are read from the environment variables HATH_CLIENT_ID
and HATH_CLIENT_KEY, or else from <data-dir>/client_login. When neither exists
and a terminal is attached, they are asked for and saved to that file.

Option names are case-insensitive; - and _ are interchangeable.
";

/// 只能在命令行上指定的选项；服务器下发的设置改不了它们。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// 存放 client_login 的目录。
    pub data_dir: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
        }
    }
}

impl Options {
    /// 应用一个选项。键的写法规则与 Settings::apply 相同。
    pub fn apply(&mut self, key: &str, value: &str) -> Result<(), ApplyError> {
        match setting_key(key).as_str() {
            "data_dir" => self.data_dir = PathBuf::from(value),
            _ => return Err(ApplyError::Unknown),
        }
        Ok(())
    }
}

/// 把一个参数拆成键和值；不以 -- 开头的不是合法参数。
fn split_arg(arg: &str) -> Option<(&str, &str)> {
    let arg = arg.strip_prefix("--")?;
    Some(arg.split_once('=').unwrap_or((arg, "true")))
}

/// 解析命令行参数。与官方客户端一样，不认识或取值无效的参数只告警，不中止启动。
pub fn parse(args: impl IntoIterator<Item = String>) -> (Options, Settings) {
    let mut options = Options::default();
    let mut settings = Settings::default();
    for arg in args {
        let Some((key, value)) = split_arg(&arg) else {
            warn!("Invalid command argument: {arg}");
            continue;
        };
        let result = match options.apply(key, value) {
            Err(ApplyError::Unknown) => settings.apply(key, value),
            result => result,
        };
        if let Err(error) = result {
            warn!("Ignoring {arg}: {error}");
        }
    }
    (options, settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_arguments_like_the_official_client() {
        assert_eq!(split_arg("--port=4443"), Some(("port", "4443")));
        assert_eq!(
            split_arg("--rpc-path=17/rpc?a=b"),
            Some(("rpc-path", "17/rpc?a=b"))
        );
        assert_eq!(split_arg("--flag"), Some(("flag", "true")));
        assert_eq!(split_arg("-port=4443"), None);
        assert_eq!(split_arg("port=4443"), None);
    }

    #[test]
    fn routes_arguments_to_options_and_settings() {
        let args = [
            "--Data-Dir=/var/lib/hath",
            "--port=4443",
            "--max_connections=77",
            "stray",
            "--no-such-option=1",
            "--throttle-bytes=abc",
        ];
        let (options, settings) = parse(args.map(String::from));
        assert_eq!(options.data_dir, PathBuf::from("/var/lib/hath"));
        assert_eq!(settings.port, 4443);
        assert_eq!(settings.max_connections(), 77);
        assert_eq!(settings.throttle_bytes, 0);
    }
}
