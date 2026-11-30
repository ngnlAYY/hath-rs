//! 网页里的标签：按先后一个个读出来，连同各自的属性。只做到读表单够用，不是完整的 HTML 解析。

/// 一个标签。
pub(super) struct Tag {
    /// 名字，小写。
    pub(super) name: String,
    /// 是结束标签，`</form>` 那样的。
    pub(super) closing: bool,
    /// 属性：名字小写，值里的字符引用已经换回字符。
    attributes: Vec<(String, String)>,
}

impl Tag {
    /// 这个属性的值；没有写这个属性时是 None，只写了名字的是空串。
    pub(super) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
}

/// 这些元素里面的是原样的文字，不是标签。
const RAW_TEXT: [&str; 4] = ["script", "style", "textarea", "title"];

/// 把 html 里的标签按先后读出来。注释里的、脚本和样式里的不算。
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
            // 跳到它的结束标签；ASCII 的大小写换来换去，字节的位置不变
            let closing = format!("</{}", tag.name);
            rest = rest.to_ascii_lowercase().find(&closing).map_or("", |at| &rest[at..]);
        }
        tags.push(tag);
    }
    tags
}

/// 读紧跟在 `<` 后面的那个标签，返回它和它后面的文字。后面跟的不是标签（正文里单独的一个
/// `<`、`<!DOCTYPE>` 那样的声明）时是 None。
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

/// 属性的值，和它后面的文字。
fn value(text: &str) -> (&str, &str) {
    for quote in ['"', '\''] {
        if let Some(quoted) = text.strip_prefix(quote) {
            return quoted.split_once(quote).unwrap_or((quoted, ""));
        }
    }
    let end = text.find(|c: char| c.is_ascii_whitespace() || c == '>').unwrap_or(text.len());
    text.split_at(end)
}

/// 把字符引用（`&amp;`、`&#39;` 那样的）换回字符。不认识的原样留着，同浏览器一样。
fn unescape(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        plain.push_str(&rest[..at]);
        rest = &rest[at..];
        let (character, length) = reference(rest).unwrap_or(('&', 1));
        plain.push(character);
        rest = &rest[length..];
    }
    plain + rest
}

/// text 开头的那个字符引用指的字符，和这个引用有多长。
fn reference(text: &str) -> Option<(char, usize)> {
    let end = text.find(';')?;
    let name = &text[1..end];
    let character = match name {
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
    Some((character, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 各个标签写成“名字 属性=值 …”，结束标签前面带 /。
    fn read(html: &str) -> Vec<String> {
        let written = |tag: &Tag| {
            let slash = if tag.closing { "/" } else { "" };
            let attributes: String =
                tag.attributes.iter().map(|(key, value)| format!(" {key}={value}")).collect();
            format!("{slash}{}{attributes}", tag.name)
        };
        tags(html).iter().map(written).collect()
    }

    #[test]
    fn attributes_are_read_however_they_are_quoted() {
        let html =
            r#"<INPUT Type="text" NAME='f_port' value=4443 disabled / ><br/><a href = "x>y">"#;
        assert_eq!(
            read(html),
            ["input type=text name=f_port value=4443 disabled=", "br", "a href=x>y"]
        );
    }

    #[test]
    fn character_references_in_values_are_turned_back_into_characters() {
        let html =
            r#"<input value="a &amp; b &lt;&gt; &quot;c&quot; &#039;d&#x27; &#30418; &nbsp;">"#;
        assert_eq!(read(html), ["input value=a & b <> \"c\" 'd' 盒 \u{a0}"]);
        // 不认识的、没有写完的，原样留着
        let html = r#"<input value="&copy; &bogus; AT&T &#xZZ; &#1114112; a&b">"#;
        assert_eq!(read(html), ["input value=&copy; &bogus; AT&T &#xZZ; &#1114112; a&b"]);
    }

    #[test]
    fn what_is_in_comments_scripts_and_styles_is_not_a_tag() {
        let html = "<p><!-- <input name=a> --><script>if (a<b) x = '<input name=b>';</SCRIPT>\
                    <style>a>b{}</style><textarea name=t><input name=c></textarea><b>";
        assert_eq!(
            read(html),
            ["p", "script", "/script", "style", "/style", "textarea name=t", "/textarea", "b"]
        );
    }

    #[test]
    fn text_that_is_not_markup_and_markup_that_never_ends_do_no_harm() {
        assert_eq!(read("1 < 2 <!DOCTYPE html><?xml?><b>3 > 2"), ["b"]);
        assert_eq!(read("<a href=\"never closed"), ["a href=never closed"]);
        assert_eq!(read("<a =b><!-- never closed <b>"), ["a =b"]);
        assert_eq!(read("<script>never closed <b>"), ["script"]);
        assert_eq!(read("<"), [""; 0]);
    }
}
