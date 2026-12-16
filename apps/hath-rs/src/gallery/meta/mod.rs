//! Gallery metadata parser and directory-naming rules.

use std::collections::BTreeMap;

use hath_protocol::hvfile::is_lower_hex;
use hath_protocol::sign::sha1_hex;

const FILE_TYPES: [&str; 4] = ["jpg", "gif", "png", "webp"];
const MAX_FILENAME_LENGTH: usize = 250;
const FORBIDDEN: [char; 6] = ['*', '"', '\\', '<', '>', '?'];
const ELLIPSIS: &str = "...";
/// Linux 上一个文件名最多这么多字节。
const NAME_MAX: usize = 255;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gallery {
    pub(crate) gid: u32,
    pub(crate) minxres: String,
    pub(crate) title: String,
    pub(crate) files: Vec<GalleryFile>,
    pub(crate) information: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GalleryFile {
    pub(crate) page: u32,
    pub(crate) fileindex: u32,
    pub(crate) xres: String,
    pub(crate) sha1: Option<String>,
    pub(crate) filename: String,
}

impl Gallery {
    /// 画廊的目录名：标题加编号，太长就把标题截短、加上省略号。长度和官方客户端一样按 UTF-16
    /// 码元算，不超过 max_length；另外整个名字不超过文件系统收的 255 字节：中日文一个字占三个字节，
    /// 只按码元算的话，长标题会建不出目录。
    pub(crate) fn directory_name(&self, max_length: usize) -> String {
        let postfix = format!(" [{}]", self.fallback_directory_name());
        let whole = self.title.encode_utf16().count() + postfix.len() <= max_length
            && self.title.len() + postfix.len() <= NAME_MAX;
        if whole {
            return format!("{}{postfix}", self.title);
        }
        let taken = postfix.len() + ELLIPSIS.len();
        let (units, bytes) = (max_length.saturating_sub(taken), NAME_MAX.saturating_sub(taken));
        let (mut used_units, mut used_bytes) = (0, 0);
        let kept: String = self
            .title
            .chars()
            .take_while(|character| {
                used_units += character.len_utf16();
                used_bytes += character.len_utf8();
                used_units <= units && used_bytes <= bytes
            })
            .collect();
        format!("{kept}{ELLIPSIS}{postfix}")
    }

    pub(crate) fn fallback_directory_name(&self) -> String {
        if self.minxres == "org" {
            self.gid.to_string()
        } else {
            format!("{}-{}x", self.gid, self.minxres)
        }
    }
}

/// 解析 fetchqueue 答来的元数据；不合规时给出记进日志的原因。
pub(crate) fn parse(meta: &str, client_key: &str) -> Result<Gallery, &'static str> {
    let (mut gid, mut file_count, mut minxres, mut dlhash, mut title) =
        (None, None, None, None, None);
    let mut lines = meta.trim_end_matches('\n').split('\n');
    // take_while 会把分隔的 FILELIST、INFORMATION 行一并吃掉。
    for line in lines.by_ref().take_while(|&line| line != "FILELIST") {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        match key {
            "GID" => gid = Some(number(value, "the gallery ID is not a number")?),
            "FILECOUNT" => file_count = Some(number(value, "the file count is not a number")?),
            "MINXRES" => {
                let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
                if value != "org" && !digits {
                    return Err("the resolution is invalid");
                }
                minxres = Some(value.to_owned());
            }
            "DLHASH" => {
                if value.len() != 40 || !is_lower_hex(value) {
                    return Err("the hash of the file list is invalid");
                }
                dlhash = Some(value);
            }
            "TITLE" => title = Some(sanitize_title(value)),
            _ => {}
        }
    }

    let mut files = BTreeMap::new();
    let mut signed = client_key.to_owned();
    for line in lines.by_ref().take_while(|&line| line != "INFORMATION") {
        if !line.is_empty() {
            signed.push('\n');
            signed.push_str(line);
            let file = parse_file(line)?;
            files.insert(file.page, file);
        }
    }
    let information = lines.flat_map(|line| [line, "\n"]).collect();

    if dlhash != Some(sha1_hex(&signed).as_str()) {
        return Err("the file list does not match its hash");
    }
    let (Some(gid), Some(file_count), Some(minxres), Some(title)) =
        (gid, file_count, minxres, title)
    else {
        return Err("the header is incomplete");
    };
    if gid == 0 || file_count == 0 || !files.keys().copied().eq(1..=file_count) {
        return Err("the file list is incomplete");
    }
    Ok(Gallery { gid, minxres, title, files: files.into_values().collect(), information })
}

fn number(value: &str, complaint: &'static str) -> Result<u32, &'static str> {
    value.parse().map_err(|_| complaint)
}

fn sanitize_title(title: &str) -> String {
    let cleaned = title.replace(":|", "").replace(FORBIDDEN, "");
    cleaned
        .split(|c: char| c.is_ascii_whitespace() || c == '\x0b')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_file(line: &str) -> Result<GalleryFile, &'static str> {
    let malformed = "a line of the file list is malformed";
    let mut fields = line.splitn(6, ' ');
    let mut field = || fields.next().ok_or(malformed);
    let page = number(field()?, "a page number is invalid")?;
    let fileindex = number(field()?, "a file index is invalid")?;
    let xres = field()?.to_owned();
    let sha1 = Some(field()?).filter(|&sha1| sha1 != "unknown").map(str::to_owned);
    let (filetype, name) = (field()?, field()?);

    let safe = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    let valid = (1..=MAX_FILENAME_LENGTH).contains(&name.len()) && name.chars().all(safe);
    if !valid || name.contains("..") {
        return Err("a filename is invalid");
    }
    if !FILE_TYPES.contains(&filetype) {
        return Err("a file type is invalid");
    }
    Ok(GalleryFile { page, fileindex, xres, sha1, filename: format!("{name}.{filetype}") })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::tests::gallery_meta;
    use crate::rpc::mock::KEY;

    #[test]
    fn rejects_malformed_or_forged_metadata() {
        let good = gallery_meta(77, "\n1 1 org unknown jpg a");
        assert!(parse(&good, KEY).is_ok());
        let malformed = "a line of the file list is malformed";
        let mut cases: Vec<_> = [
            (malformed, "1"),
            (malformed, "1 500"),
            (malformed, "1 500 org"),
            (malformed, "1 500 org unknown"),
            (malformed, "1 500 org unknown jpg"),
            ("a page number is invalid", "x 500 org unknown jpg a"),
            ("a file index is invalid", "1 x org unknown jpg a"),
            ("a file type is invalid", "1 500 org unknown exe a"),
            ("a filename is invalid", "1 500 org unknown jpg a/b"),
            ("a filename is invalid", "1 500 org unknown jpg a..b"),
            ("a filename is invalid", "1 500 org unknown jpg "),
            ("a filename is invalid", &format!("1 500 org unknown jpg {}", "a".repeat(251))),
        ]
        .map(|(complaint, line)| (complaint, gallery_meta(77, &format!("\n{line}"))))
        .into();
        for (complaint, from, to) in [
            ("the gallery ID is not a number", "GID 77", "GID abc"),
            ("the file count is not a number", "FILECOUNT 1", "FILECOUNT abc"),
            ("the resolution is invalid", "MINXRES org", "MINXRES bad"),
            ("the hash of the file list is invalid", "DLHASH ", "DLHASH x"),
            ("the file list does not match its hash", "1 1 org", "1 2 org"),
            ("the header is incomplete", "TITLE", "_"),
            ("the file list is incomplete", "GID 77", "GID 0"),
            ("the file list is incomplete", "FILECOUNT 1", "FILECOUNT 0"),
            ("the file list is incomplete", "FILECOUNT 1", "FILECOUNT 2"),
        ] {
            cases.push((complaint, good.replace(from, to)));
        }
        for (complaint, meta) in cases {
            assert_eq!(parse(&meta, KEY), Err(complaint), "{meta}");
        }
    }

    #[test]
    fn directory_names_fit_the_utf16_budget_and_the_byte_limit() {
        let named = |title: &str, minxres: &str, max| {
            let (title, minxres, information) =
                (title.to_owned(), minxres.to_owned(), String::new());
            Gallery { gid: 1234, minxres, title, files: vec![], information }.directory_name(max)
        };
        assert_eq!(named("Title", "org", 125), "Title [1234]");
        assert_eq!(named("Title", "780", 125), "Title [1234-780x]");
        assert_eq!(named("abcdefghijklmnopqrstuvwxyz", "org", 20), "abcdefghij... [1234]");
        // 一个字符占两个码元的：放不下整个就不放，不超出预算
        assert_eq!(named(&"😀".repeat(20), "org", 19), format!("{}... [1234]", "😀".repeat(4)));
        // 码元数够、字节数超了的也要截：整个名字不超过 255 字节
        let fits = "漢".repeat(82);
        assert_eq!(named(&fits, "org", 125), format!("{fits} [1234]"));
        let cut = named(&"漢".repeat(83), "org", 125);
        assert_eq!((cut.as_str(), cut.len()), (&*format!("{}... [1234]", "漢".repeat(81)), 253));
    }
}
