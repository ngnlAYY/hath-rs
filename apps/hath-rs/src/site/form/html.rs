//! Minimal HTML tag tokenizer and entity unescaper for extracting the settings form.

pub(super) struct Tag {
    pub(super) name: String,
    pub(super) closing: bool,
    attributes: Vec<(String, String)>,
}

impl Tag {
    pub(super) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
}

const RAW_TEXT: [&str; 4] = ["script", "style", "textarea", "title"];

pub(super) fn tags(html: &str) -> Vec<Tag> {
    let mut tags = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            rest = comment.split_once("-->").map_or("", |(_, after)| after);
            continue;
        }
        let Some((tag, after)) = tag(rest) else {
            continue;
        };
        rest = after;
        if !tag.closing && RAW_TEXT.contains(&tag.name.as_str()) {
            let closing = format!("</{}", tag.name);
            let found = (rest.as_bytes().windows(closing.len()))
                .position(|window| window.eq_ignore_ascii_case(closing.as_bytes()));
            rest = found.map_or("", |at| &rest[at..]);
        }
        tags.push(tag);
    }
    tags
}

fn tag(text: &str) -> Option<(Tag, &str)> {
    let (closing, text) = match text.strip_prefix('/') {
        Some(text) => (true, text),
        None => (false, text),
    };
    let end = text.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(text.len());
    if end == 0 {
        return None;
    }
    let name = text[..end].to_ascii_lowercase();
    let mut rest = &text[end..];
    let mut attributes = Vec::new();
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix('>') {
            rest = after;
            break;
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '>' | '/'))
            .unwrap_or(rest.len());
        let key = rest[..end].to_ascii_lowercase();
        rest = rest[end..].trim_start();
        let written = match rest.strip_prefix('=') {
            Some(after) => {
                let (written, after) = value(after.trim_start());
                rest = after;
                unescape(written)
            }
            None => String::new(),
        };
        attributes.push((key, written));
    }
    Some((Tag { name, closing, attributes }, rest))
}

fn value(text: &str) -> (&str, &str) {
    for quote in ['"', '\''] {
        if let Some(quoted) = text.strip_prefix(quote) {
            return quoted.split_once(quote).unwrap_or((quoted, ""));
        }
    }
    let end = text.find(|c: char| c.is_ascii_whitespace() || c == '>').unwrap_or(text.len());
    text.split_at(end)
}

fn unescape(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        plain.push_str(&rest[..at]);
        rest = &rest[at..];
        let (ch, len) = reference(rest).unwrap_or(('&', 1));
        plain.push(ch);
        rest = &rest[len..];
    }
    plain + rest
}

fn reference(text: &str) -> Option<(char, usize)> {
    let end = text.find(';')?;
    let name = &text[1..end];
    let ch = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        _ => {
            let code = name.strip_prefix('#')?;
            let code = match code.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => code.parse(),
            };
            char::from_u32(code.ok()?)?
        }
    };
    Some((ch, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(html: &str) -> Vec<String> {
        tags(html)
            .iter()
            .map(|t| {
                let slash = if t.closing { "/" } else { "" };
                let attrs: String = t.attributes.iter().map(|(k, v)| format!(" {k}={v}")).collect();
                format!("{slash}{}{attrs}", t.name)
            })
            .collect()
    }

    #[test]
    fn parses_tags_attributes_entities_and_edge_cases() {
        assert_eq!(
            read(
                r#"<INPUT Type="text" NAME='f_port' value=4443 disabled / ><br/><a href = "x>y">"#
            ),
            ["input type=text name=f_port value=4443 disabled=", "br", "a href=x>y"]
        );
        assert_eq!(
            read(
                r#"<input value="a &amp; b &lt;&gt; &quot;c&quot; &#039;d&#x27; &apos;e&apos; &#30418; &nbsp;">"#
            ),
            ["input value=a & b <> \"c\" 'd' 'e' 盒 \u{a0}"]
        );
        assert_eq!(
            read(r#"<input value="&copy; &bogus; AT&T &#xZZ; &#1114112; a&b">"#),
            ["input value=&copy; &bogus; AT&T &#xZZ; &#1114112; a&b"]
        );
        assert_eq!(
            read(
                "<p><!-- <input name=a> --><script>if (a<b) x = '<input name=b>';</SCRIPT><style>a>b{}</style><textarea name=t><input name=c></textarea><b>"
            ),
            ["p", "script", "/script", "style", "/style", "textarea name=t", "/textarea", "b"]
        );
        assert_eq!(read("1 < 2 <!DOCTYPE html><?xml?><b>3 > 2"), ["b"]);
        assert_eq!(read("<a href=\"never closed"), ["a href=never closed"]);
        assert_eq!(read("<a =b><!-- never closed <b>"), ["a =b"]);
        assert_eq!(read("<script>never closed <b>"), ["script"]);
        assert_eq!(read("<"), [""; 0]);
    }
}
