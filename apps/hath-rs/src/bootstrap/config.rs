//! TOML configuration file reader; keys mirror CLI flag names without leading `--`.

use std::io;

use toml::{Table, Value};

/// 配置文件读出来是 `text`：拆成一条条键和值；读不出、看不懂时说明缘故。
pub(super) fn parse(text: io::Result<String>) -> Result<Vec<(String, String)>, String> {
    let text = text.map_err(|error| error.to_string())?;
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
