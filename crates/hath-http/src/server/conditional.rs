//! 文件响应的 ETag，以及凭它成立的条件请求和范围请求：If-None-Match、Range 和 If-Range
//! （RFC 9110）。官方客户端没有这些。有了它们，请求方手里的那一份还能用时不必重发，下载断了
//! 能接着下，视频也能拖动进度。

use std::ops::Range;

use hath_protocol::hvfile::HvFile;
use hyper::Method;
use hyper::header::{HeaderMap, IF_NONE_MATCH, IF_RANGE, RANGE};

/// 文件的 ETag。地址里的 fileid 含着内容的 SHA-1，同一个地址下的内容不会变；与 hath-rust
/// 一样，取它的前 8 位十六进制数。
pub(crate) fn etag(file: &HvFile) -> String {
    let [a, b, c, d, ..] = *file.hash();
    format!("\"{a:02x}{b:02x}{c:02x}{d:02x}\"")
}

/// 请求方手里的那一份是不是还能用：能用的话答 304 就够了。
pub(crate) fn not_modified(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|tags| tags.split(','))
        .map(str::trim)
        // If-None-Match 按弱比较：标了 W/ 的也算
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag)
}

/// 请求方只要文件的一段时，是哪一段（字节的半开区间）。
///
/// 只认 GET 上单独一段的 bytes 范围。If-Range 对不上、写法不认识、范围落在文件之外，都当作
/// 没有 Range 头，照常发整个文件：RFC 9110 允许服务器不理会它。
pub(crate) fn requested_span(
    method: &Method,
    headers: &HeaderMap,
    etag: &str,
    size: u64,
) -> Option<Range<u64>> {
    if method != Method::GET {
        return None;
    }
    if headers.get(IF_RANGE).is_some_and(|validator| validator.as_bytes() != etag.as_bytes()) {
        return None;
    }
    span(headers.get(RANGE)?.to_str().ok()?, size)
}

/// Range 头的值在长度为 size 的文件里指的那一段。
fn span(range: &str, size: u64) -> Option<Range<u64>> {
    let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
    let span = if first.is_empty() {
        // “-N”：最后 N 个字节
        size.saturating_sub(position(last)?)..size
    } else {
        let end = if last.is_empty() { size } else { position(last)?.saturating_add(1).min(size) };
        position(first)?..end
    };
    (span.start < span.end).then_some(span)
}

/// 范围里的一个位置：只能由十进制数字组成。
fn position(text: &str) -> Option<u64> {
    text.bytes().all(|byte| byte.is_ascii_digit()).then(|| text.parse().ok())?
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    const ETAG: &str = "\"0a1b2c3d\"";

    fn headers(lines: &[(&'static str, &'static str)]) -> HeaderMap {
        lines
            .iter()
            .map(|&(name, value)| (name.parse().unwrap(), HeaderValue::from_static(value)))
            .collect()
    }

    #[test]
    fn the_etag_is_the_start_of_the_hash() {
        let fileid = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567-1-jpg";
        assert_eq!(etag(&HvFile::parse(fileid).unwrap()), ETAG);
    }

    #[test]
    fn a_range_names_a_span_of_the_file() {
        assert_eq!(span("bytes=0-0", 10), Some(0..1));
        assert_eq!(span("bytes=2-5", 10), Some(2..6));
        assert_eq!(span("bytes=2-", 10), Some(2..10));
        assert_eq!(span("bytes=-3", 10), Some(7..10));
        // 超出文件末尾的部分截掉
        assert_eq!(span("bytes=2-99", 10), Some(2..10));
        assert_eq!(span("bytes=-99", 10), Some(0..10));
    }

    #[test]
    fn a_range_that_cannot_be_served_is_ignored() {
        for range in [
            "bytes=10-",
            "bytes=5-2",
            "bytes=-0",
            "bytes=-",
            "bytes=0-1,5-6",
            "bytes=+1-2",
            "bytes=a-b",
            "bytes=5",
            "lines=0-1",
            "",
        ] {
            assert_eq!(span(range, 10), None, "{range}");
        }
        assert_eq!(span("bytes=0-", 0), None);
    }

    #[test]
    fn ranges_are_for_get_and_only_while_the_validator_matches() {
        let plain = headers(&[("range", "bytes=2-5")]);
        assert_eq!(requested_span(&Method::GET, &plain, ETAG, 10), Some(2..6));
        assert_eq!(requested_span(&Method::HEAD, &plain, ETAG, 10), None);
        assert_eq!(requested_span(&Method::GET, &HeaderMap::new(), ETAG, 10), None);

        let current = headers(&[("range", "bytes=2-5"), ("if-range", ETAG)]);
        assert_eq!(requested_span(&Method::GET, &current, ETAG, 10), Some(2..6));
        let outdated = headers(&[("range", "bytes=2-5"), ("if-range", "\"ffffffff\"")]);
        assert_eq!(requested_span(&Method::GET, &outdated, ETAG, 10), None);
    }

    #[test]
    fn a_matching_tag_means_not_modified() {
        assert!(!not_modified(&HeaderMap::new(), ETAG));
        assert!(not_modified(&headers(&[("if-none-match", ETAG)]), ETAG));
        assert!(not_modified(&headers(&[("if-none-match", "*")]), ETAG));
        assert!(not_modified(&headers(&[("if-none-match", "\"x\", W/\"0a1b2c3d\"")]), ETAG));
        assert!(!not_modified(&headers(&[("if-none-match", "\"ffffffff\"")]), ETAG));
    }
}
