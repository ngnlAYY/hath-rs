//! 配置文件：一张 TOML 写的表，键是命令行选项去掉 -- 之后的名字。

use std::fs;

use toml::{Table, Value};

/// 读配置文件，返回里面的各个选项：名字，和写成命令行上那样的值。文件读不了、不是 TOML、
/// 或者哪个值不是字符串、整数、布尔，返回原因。
pub(super) fn read(path: &str) -> Result<Vec<(String, String)>, String> {
    parse(&fs::read_to_string(path).map_err(|error| error.to_string())?)
}

fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let table: Table = text.parse().map_err(|error: toml::de::Error| {
        // 只说哪一行、什么毛病，不照抄原文：文件里可以有代理的口令
        let before = error.span().and_then(|span| text.get(..span.start)).unwrap_or_default();
        format!("line {}: {}", before.matches('\n').count() + 1, error.message())
    })?;
    let written = |(name, value)| {
        let value = match value {
            Value::String(value) => value,
            Value::Integer(value) => value.to_string(),
            Value::Boolean(value) => value.to_string(),
            _ => return Err(format!("{name} has to be a string, an integer or true/false")),
        };
        Ok((name, value))
    };
    table.into_iter().map(written).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_read_as_they_would_be_written_on_the_command_line() {
        let text = "# 注释\ncache-dir = \"/var/cache/hath\" # 行尾的注释\nport = 4443\nenable-h3 = true\nsni-strict = false\n";
        let expected = [
            ("cache-dir", "/var/cache/hath"),
            ("enable-h3", "true"),
            ("port", "4443"),
            ("sni-strict", "false"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(parse(text).unwrap(), expected);
        assert_eq!(parse("").unwrap(), []);
    }

    #[test]
    fn values_that_no_option_takes_are_turned_down() {
        for text in
            ["port = [4443]", "port = 44.43", "[network]\nport = 4443", "since = 2026-01-01"]
        {
            let reason = parse(text).unwrap_err();
            assert!(reason.ends_with("has to be a string, an integer or true/false"), "{reason}");
        }
    }

    #[test]
    fn what_is_not_toml_is_reported_by_its_line_and_not_quoted() {
        let reason =
            parse("port = 4443\nproxy = socks5://user:hunter2@127.0.0.1:1080\n").unwrap_err();
        assert!(reason.starts_with("line 2: "), "{reason}");
        assert!(!reason.contains("hunter2"), "{reason}");
        // 同一个名字写了两遍也不算数
        assert!(parse("port = 1\nport = 2\n").unwrap_err().starts_with("line 2: "));
    }

    #[test]
    fn a_file_that_cannot_be_read_is_reported() {
        let reason = read("/no/such/dir/hath-rs.toml").unwrap_err();
        assert!(reason.contains("No such file"), "{reason}");
    }
}
