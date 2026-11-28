//! 服务器下发的画廊元数据：头部几行、文件清单、说明文字。

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use hath_protocol::hvfile::is_lower_hex;
use hath_protocol::sign::sha1_hex;

/// 存盘时接受的文件类型，与官方客户端一致。
const FILE_TYPES: [&str; 4] = ["jpg", "gif", "png", "webp"];

/// 清单里的文件名（不含扩展名）最长这么多个字符。
const MAX_FILENAME_LENGTH: usize = 250;

/// 标题里不能留在目录名里的字符。官方客户端的正则还想去掉冒号和竖线，但写成了只去掉
/// 连在一起的“:|”；这里照它实际的行为来，目录名才对得上。
const FORBIDDEN: [char; 6] = ['*', '"', '\\', '<', '>', '?'];

/// 标题被截短时接在后面的省略号。
const ELLIPSIS: &str = "...";

/// 元数据不能用的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetaError {
    /// 格式不对；附带的是哪里不对。
    Malformed(&'static str),
    /// 文件清单与 DLHASH 对不上：它不是服务器发给本客户端的。
    HashMismatch,
}

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => f.write_str(what),
            Self::HashMismatch => f.write_str("the file list does not match its hash"),
        }
    }
}

impl Error for MetaError {}

/// 一个要下载的画廊。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gallery {
    pub(crate) gid: u32,
    /// 下载的分辨率：org 是原图，否则是横向的像素数。
    pub(crate) minxres: String,
    /// 去掉了不能用在目录名里的字符的标题。
    pub(crate) title: String,
    /// 按页码排列的文件。
    pub(crate) files: Vec<GalleryFile>,
    /// galleryinfo.txt 的内容。
    pub(crate) information: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GalleryFile {
    pub(crate) page: u32,
    pub(crate) fileindex: u32,
    pub(crate) xres: String,
    /// 内容应有的 SHA-1（十六进制）；服务器不知道时是 None。
    pub(crate) sha1: Option<String>,
    /// 存盘的文件名，带扩展名。
    pub(crate) filename: String,
}

impl Gallery {
    /// 下载目录里这个画廊的目录名：标题后面跟着 gid 和分辨率。总长超过 max_length 时把标题
    /// 截短；与官方客户端一样，长度按 UTF-16 的码元算，但不会把一个字符截成两半。
    pub(crate) fn directory_name(&self, max_length: usize) -> String {
        let postfix = format!(" [{}]", self.fallback_directory_name());
        let title_length = self.title.encode_utf16().count();
        if title_length + postfix.len() <= max_length {
            return format!("{}{postfix}", self.title);
        }
        let budget = max_length.saturating_sub(postfix.len() + ELLIPSIS.len());
        let mut used = 0;
        let kept: String = self
            .title
            .chars()
            .take_while(|character| {
                let fits = used < budget;
                used += character.len_utf16();
                fits
            })
            .collect();
        format!("{kept}{ELLIPSIS}{postfix}")
    }

    /// 文件系统不接受带标题的目录名时用的名字：只有 gid 和分辨率。
    pub(crate) fn fallback_directory_name(&self) -> String {
        if self.minxres == "org" {
            self.gid.to_string()
        } else {
            format!("{}-{}x", self.gid, self.minxres)
        }
    }
}

/// 解析并核对元数据。client_key 是客户端密钥：文件清单的哈希是带着它算的。
pub(crate) fn parse(meta: &str, client_key: &str) -> Result<Gallery, MetaError> {
    enum Section {
        Header,
        Files,
        Information,
    }

    let (mut gid, mut file_count, mut minxres, mut dlhash, mut title) =
        (None, None, None, None, None);
    let mut files = BTreeMap::new();
    let mut signed = client_key.to_owned();
    let mut information = String::new();
    let mut section = Section::Header;
    // 与官方客户端一样，末尾的空行不算数
    for line in meta.trim_end_matches('\n').split('\n') {
        match (&section, line) {
            (Section::Header, "FILELIST") => section = Section::Files,
            (Section::Files, "INFORMATION") => section = Section::Information,
            (Section::Header | Section::Files, "") => {}
            (Section::Header, _) => {
                let (key, value) = line.split_once(' ').unwrap_or((line, ""));
                match key {
                    "GID" => gid = Some(number(value, "the gallery ID is not a number")?),
                    "FILECOUNT" => {
                        file_count = Some(number(value, "the file count is not a number")?);
                    }
                    "MINXRES" => {
                        let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
                        if value != "org" && !digits {
                            return Err(MetaError::Malformed("the resolution is invalid"));
                        }
                        minxres = Some(value.to_owned());
                    }
                    "DLHASH" => {
                        if value.len() != 40 || !is_lower_hex(value) {
                            return Err(MetaError::Malformed(
                                "the hash of the file list is invalid",
                            ));
                        }
                        dlhash = Some(value);
                    }
                    "TITLE" => title = Some(sanitize_title(value)),
                    _ => {}
                }
            }
            (Section::Files, _) => {
                signed.push('\n');
                signed.push_str(line);
                let file = parse_file(line)?;
                files.insert(file.page, file);
            }
            (Section::Information, _) => {
                information.push_str(line);
                information.push('\n');
            }
        }
    }

    if dlhash != Some(sha1_hex(&signed).as_str()) {
        return Err(MetaError::HashMismatch);
    }
    let incomplete = MetaError::Malformed("the header is incomplete");
    let (gid, file_count) = (gid.ok_or(incomplete)?, file_count.ok_or(incomplete)?);
    let (minxres, title) = (minxres.ok_or(incomplete)?, title.ok_or(incomplete)?);
    // 页码必须正好是 1 到 file_count
    let pages = files.keys().copied();
    if gid == 0 || file_count == 0 || !pages.eq(1..=file_count) {
        return Err(MetaError::Malformed("the file list is incomplete"));
    }
    Ok(Gallery {
        gid,
        minxres,
        title,
        files: files.into_values().collect(),
        information,
    })
}

fn number(value: &str, complaint: &'static str) -> Result<u32, MetaError> {
    value.parse().map_err(|_| MetaError::Malformed(complaint))
}

/// 去掉不能用在目录名里的字符，再把连续的空白压成一个空格、去掉首尾的空白。
fn sanitize_title(title: &str) -> String {
    let cleaned = title.replace(":|", "").replace(FORBIDDEN, "");
    let words: Vec<&str> = cleaned
        .split(|character: char| character.is_ascii_whitespace() || character == '\x0b')
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ")
}

/// 清单里的一行：page fileindex xres sha1 filetype filename。
fn parse_file(line: &str) -> Result<GalleryFile, MetaError> {
    let malformed = MetaError::Malformed("a line of the file list is malformed");
    let mut fields = line.splitn(6, ' ');
    let mut field = || fields.next().ok_or(malformed);
    let page = number(field()?, "a page number is invalid")?;
    let fileindex = number(field()?, "a file index is invalid")?;
    let xres = field()?.to_owned();
    let sha1 = Some(field()?).filter(|&sha1| sha1 != "unknown");
    let (filetype, name) = (field()?, field()?);

    let safe = |character: char| character.is_ascii_alphanumeric() || "._-".contains(character);
    if name.is_empty()
        || name.len() > MAX_FILENAME_LENGTH
        || !name.chars().all(safe)
        || name.contains("..")
    {
        return Err(MetaError::Malformed("a filename is invalid"));
    }
    if !FILE_TYPES.contains(&filetype) {
        return Err(MetaError::Malformed("a file type is invalid"));
    }
    Ok(GalleryFile {
        page,
        fileindex,
        xres,
        sha1: sha1.map(str::to_owned),
        filename: format!("{name}.{filetype}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    const FILES: [&str; 2] = [
        "1 500 org da39a3ee5e6b4b0d3255bfef95601890afd80709 jpg first_page",
        "2 501 780 unknown png second-page",
    ];

    /// 一份元数据：头部是 header，清单是 files，哈希按清单算好。
    fn meta(header: &str, files: &[&str]) -> String {
        let listed: String = files.iter().map(|file| format!("\n{file}")).collect();
        let dlhash = sha1_hex(&format!("{KEY}{listed}"));
        format!("{header}\nDLHASH {dlhash}\nFILELIST{listed}\n\nINFORMATION\nTitle: x\n\nTags: y\n")
    }

    const HEADER: &str = "GID 77\nFILECOUNT 2\nMINXRES 780\nTITLE  A \"test\":  gallery? ";

    #[test]
    fn a_gallery_is_read_from_its_three_sections() {
        let gallery = parse(&meta(HEADER, &FILES), KEY).unwrap();

        assert_eq!((gallery.gid, gallery.minxres.as_str()), (77, "780"));
        assert_eq!(gallery.title, "A test: gallery");
        assert_eq!(gallery.information, "Title: x\n\nTags: y\n");
        assert_eq!(
            gallery.files,
            [
                GalleryFile {
                    page: 1,
                    fileindex: 500,
                    xres: "org".to_owned(),
                    sha1: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_owned()),
                    filename: "first_page.jpg".to_owned(),
                },
                GalleryFile {
                    page: 2,
                    fileindex: 501,
                    xres: "780".to_owned(),
                    sha1: None,
                    filename: "second-page.png".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn the_file_list_must_be_the_one_the_server_signed() {
        let tampered = meta(HEADER, &FILES).replace("1 500 org", "1 999 org");
        assert_eq!(parse(&tampered, KEY), Err(MetaError::HashMismatch));
        assert_eq!(
            parse(&meta(HEADER, &FILES), "ABCDEFGHIJ0123456789"),
            Err(MetaError::HashMismatch)
        );
    }

    #[test]
    fn filenames_that_could_leave_the_directory_are_refused() {
        for name in ["../escape", "a/b", "a..b", ""] {
            let file = format!("1 500 org unknown jpg {name}");
            let header = HEADER.replace("FILECOUNT 2", "FILECOUNT 1");
            let result = parse(&meta(&header, &[&file]), KEY);
            assert!(matches!(result, Err(MetaError::Malformed(_))), "{name}");
        }
        let executable = "1 500 org unknown exe page";
        assert!(parse(&meta(HEADER, &[executable, FILES[1]]), KEY).is_err());
    }

    #[test]
    fn every_page_must_be_listed() {
        assert!(parse(&meta(HEADER, &FILES[..1]), KEY).is_err());
        let header = HEADER.replace("FILECOUNT 2", "FILECOUNT 3");
        assert!(parse(&meta(&header, &FILES), KEY).is_err());
        assert!(parse(&meta("GID 77\nFILECOUNT 2", &FILES), KEY).is_err());
    }

    fn titled(title: &str, minxres: &str) -> Gallery {
        Gallery {
            gid: 1234,
            minxres: minxres.to_owned(),
            title: title.to_owned(),
            files: Vec::new(),
            information: String::new(),
        }
    }

    #[test]
    fn the_directory_is_named_after_the_title_gid_and_resolution() {
        assert_eq!(titled("Title", "org").directory_name(125), "Title [1234]");
        assert_eq!(
            titled("Title", "780").directory_name(125),
            "Title [1234-780x]"
        );
        assert_eq!(
            titled("Title", "780").fallback_directory_name(),
            "1234-780x"
        );
    }

    #[test]
    fn a_long_title_is_cut_short_without_splitting_a_character() {
        // 后缀 7 个字符、省略号 3 个，标题还剩 10 个码元的余地
        let name = titled("abcdefghijklmnopqrstuvwxyz", "org").directory_name(20);
        assert_eq!(name, "abcdefghij... [1234]");

        // 每个表情占两个码元：第五个从第 8 个码元开始，还在余地之内，所以整个留下
        let name = titled(&"😀".repeat(20), "org").directory_name(19);
        assert_eq!(name, format!("{}... [1234]", "😀".repeat(5)));
    }
}
