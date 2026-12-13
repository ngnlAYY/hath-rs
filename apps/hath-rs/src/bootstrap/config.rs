//! TOML configuration file reader; keys mirror CLI flag names without leading `--`.

use std::fs;

use toml::{Table, Value};

pub(super) fn read(path: &str) -> Result<Vec<(String, String)>, String> {
    parse(&fs::read_to_string(path).map_err(|error| error.to_string())?)
}

pub(super) fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let table: Table = text.parse().map_err(|error: toml::de::Error| {
        // Report only line number and message without quoting values (which may contain proxy passwords).
        let before = error.span().and_then(|span| text.get(..span.start)).unwrap_or_default();
        format!("line {}: {}", before.matches('\n').count() + 1, error.message())
    })?;
    table
        .into_iter()
        .map(|(name, value)| {
            let value = match value {
                Value::String(s) => s,
                Value::Integer(i) => i.to_string(),
                Value::Boolean(b) => b.to_string(),
                _ => return Err(format!("{name} has to be a string, an integer or true/false")),
            };
            Ok((name, value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_toml_and_rejects_invalid_inputs() {
        let text = "# comment\ncache-dir = \"/var/cache/hath\" # tail\nport = 4443\nenable-h3 = true\nsni-strict = false\n";
        let expected = [
            ("cache-dir", "/var/cache/hath"),
            ("enable-h3", "true"),
            ("port", "4443"),
            ("sni-strict", "false"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        assert_eq!(parse(text).unwrap(), expected);
        assert_eq!(parse("").unwrap(), []);

        for bad in ["port = [4443]", "port = 44.43", "[network]\nport = 4443", "since = 2026-01-01"]
        {
            let err = parse(bad).unwrap_err();
            assert!(err.ends_with("has to be a string, an integer or true/false"), "{err}");
        }

        let err = parse("port = 4443\nproxy = socks5://user:hunter2@127.0.0.1:1080\n").unwrap_err();
        assert!(err.starts_with("line 2: ") && !err.contains("hunter2"), "{err}");
        assert!(parse("port = 1\nport = 2\n").unwrap_err().starts_with("line 2: "));
        assert!(read("/no/such/dir/hath-rs.toml").unwrap_err().contains("No such file"));
    }
}
