//! 够读路由器那几份 XML 的一点办法：按标签名找元素，不理会命名空间和属性。

use std::iter;

/// 所有 name 元素的内容，按出现的先后。
pub(crate) fn elements<'a>(
    mut xml: &'a str,
    name: &str,
) -> impl Iterator<Item = &'a str> + use<'a> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    iter::from_fn(move || {
        let (_, rest) = xml.split_once(&open)?;
        let (content, rest) = rest.split_once(&close)?;
        xml = rest;
        Some(content)
    })
}

/// 头一个 name 元素里的文字，两头的空白不算。
pub(crate) fn text<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    elements(xml, name).next().map(str::trim)
}

/// 把文字里的实体换回字符。
pub(crate) fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_are_found_by_name() {
        let xml = "<list><item> a </item><items>no</items><item>b</item><item>cut";
        assert_eq!(elements(xml, "item").collect::<Vec<_>>(), [" a ", "b"]);
        assert_eq!(text(xml, "item"), Some("a"));
        assert_eq!(text(xml, "items"), Some("no"));
        assert_eq!(text(xml, "other"), None);
    }

    #[test]
    fn entities_are_turned_back_into_characters() {
        assert_eq!(unescape("/ctl?a=1&amp;b=&lt;2&gt;"), "/ctl?a=1&b=<2>");
        // 写成实体的 & 后面跟着的字，不再当实体看
        assert_eq!(unescape("&amp;lt;"), "&lt;");
    }
}
