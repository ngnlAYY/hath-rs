//! 文件响应的 ETag 与条件请求/范围请求（RFC 9110）。

use std::ops::Range;

use hath_protocol::hvfile::HvFile;
use hyper::Method;
use hyper::header::{HeaderMap, HeaderValue, IF_NONE_MATCH, IF_RANGE, RANGE};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// 文件的 ETag，取内容 SHA-1 的前 8 位十六进制数。
pub(crate) fn etag(file: &HvFile) -> HeaderValue {
    let [a, b, c, d, ..] = *file.hash();
    let mut buf = [b'"'; 10];
    for (i, byte) in [a, b, c, d].into_iter().enumerate() {
        buf[1 + i * 2] = HEX[usize::from(byte >> 4)];
        buf[2 + i * 2] = HEX[usize::from(byte & 0x0f)];
    }
    HeaderValue::from_bytes(&buf).unwrap_or_else(|_| HeaderValue::from_static("\"\""))
}

pub(crate) fn not_modified(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    let etag = etag.as_bytes();
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|tags| tags.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag).as_bytes() == etag)
}

pub(crate) fn requested_span(
    method: &Method,
    headers: &HeaderMap,
    etag: &HeaderValue,
    size: u64,
) -> Option<Range<u64>> {
    if method != Method::GET {
        return None;
    }
    if headers.get(IF_RANGE).is_some_and(|validator| validator != etag) {
        return None;
    }
    span(headers.get(RANGE)?.to_str().ok()?, size)
}

fn span(range: &str, size: u64) -> Option<Range<u64>> {
    let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
    let span = if first.is_empty() {
        size.saturating_sub(position(last)?)..size
    } else {
        let end = if last.is_empty() { size } else { position(last)?.saturating_add(1).min(size) };
        position(first)?..end
    };
    (span.start < span.end).then_some(span)
}

fn position(text: &str) -> Option<u64> {
    text.bytes().all(|byte| byte.is_ascii_digit()).then(|| text.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag() -> HeaderValue {
        HeaderValue::from_static("\"0a1b2c3d\"")
    }

    fn headers(lines: &[(&'static str, &'static str)]) -> HeaderMap {
        lines
            .iter()
            .map(|&(name, value)| (name.parse().unwrap(), HeaderValue::from_static(value)))
            .collect()
    }

    #[test]
    fn etag_ranges_and_not_modified() {
        let fileid = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567-1-jpg";
        let etag = etag(&HvFile::parse(fileid).unwrap());
        assert_eq!(etag, tag());

        for (r, expected) in [
            ("bytes=0-0", Some(0..1)),
            ("bytes=2-5", Some(2..6)),
            ("bytes=2-", Some(2..10)),
            ("bytes=-3", Some(7..10)),
            ("bytes=2-99", Some(2..10)),
            ("bytes=-99", Some(0..10)),
            ("bytes=10-", None),
            ("bytes=5-2", None),
            ("bytes=-0", None),
            ("bytes=-", None),
            ("bytes=0-1,5-6", None),
            ("bytes=+1-2", None),
            ("bytes=a-b", None),
            ("bytes=5", None),
            ("lines=0-1", None),
            ("", None),
        ] {
            assert_eq!(span(r, 10), expected, "{r}");
        }
        assert_eq!(span("bytes=0-", 0), None);

        let plain = headers(&[("range", "bytes=2-5")]);
        assert_eq!(requested_span(&Method::GET, &plain, &etag, 10), Some(2..6));
        assert_eq!(requested_span(&Method::HEAD, &plain, &etag, 10), None);
        assert_eq!(requested_span(&Method::GET, &HeaderMap::new(), &etag, 10), None);
        assert_eq!(
            requested_span(
                &Method::GET,
                &headers(&[("range", "bytes=2-5"), ("if-range", "\"0a1b2c3d\"")]),
                &etag,
                10
            ),
            Some(2..6)
        );
        assert_eq!(
            requested_span(
                &Method::GET,
                &headers(&[("range", "bytes=2-5"), ("if-range", "\"ffffffff\"")]),
                &etag,
                10
            ),
            None
        );

        assert!(!not_modified(&HeaderMap::new(), &etag));
        for (val, expected) in [
            ("\"0a1b2c3d\"", true),
            ("*", true),
            ("\"x\", W/\"0a1b2c3d\"", true),
            ("\"ffffffff\"", false),
        ] {
            assert_eq!(not_modified(&headers(&[("if-none-match", val)]), &etag), expected, "{val}");
        }
    }
}
