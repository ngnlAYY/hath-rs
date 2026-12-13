//! Gallery metadata parser and directory-naming rules.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use hath_protocol::hvfile::is_lower_hex;
use hath_protocol::sign::sha1_hex;

const FILE_TYPES: [&str; 4] = ["jpg", "gif", "png", "webp"];
const MAX_FILENAME_LENGTH: usize = 250;
const FORBIDDEN: [char; 6] = ['*', '"', '\\', '<', '>', '?'];
const ELLIPSIS: &str = "...";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetaError {
    Malformed(&'static str),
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
    pub(crate) fn directory_name(&self, max_length: usize) -> String {
        let postfix = format!(" [{}]", self.fallback_directory_name());
        if self.title.encode_utf16().count() + postfix.len() <= max_length {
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

    pub(crate) fn fallback_directory_name(&self) -> String {
        if self.minxres == "org" {
            self.gid.to_string()
        } else {
            format!("{}-{}x", self.gid, self.minxres)
        }
    }
}

pub(crate) fn parse(meta: &str, client_key: &str) -> Result<Gallery, MetaError> {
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
                    return Err(MetaError::Malformed("the resolution is invalid"));
                }
                minxres = Some(value.to_owned());
            }
            "DLHASH" => {
                if value.len() != 40 || !is_lower_hex(value) {
                    return Err(MetaError::Malformed("the hash of the file list is invalid"));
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
        return Err(MetaError::HashMismatch);
    }
    let incomplete = MetaError::Malformed("the header is incomplete");
    let (gid, file_count) = (gid.ok_or(incomplete)?, file_count.ok_or(incomplete)?);
    let (minxres, title) = (minxres.ok_or(incomplete)?, title.ok_or(incomplete)?);
    if gid == 0 || file_count == 0 || !files.keys().copied().eq(1..=file_count) {
        return Err(MetaError::Malformed("the file list is incomplete"));
    }
    Ok(Gallery { gid, minxres, title, files: files.into_values().collect(), information })
}

fn number(value: &str, complaint: &'static str) -> Result<u32, MetaError> {
    value.parse().map_err(|_| MetaError::Malformed(complaint))
}

fn sanitize_title(title: &str) -> String {
    let cleaned = title.replace(":|", "").replace(FORBIDDEN, "");
    cleaned
        .split(|c: char| c.is_ascii_whitespace() || c == '\x0b')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_file(line: &str) -> Result<GalleryFile, MetaError> {
    let malformed = MetaError::Malformed("a line of the file list is malformed");
    let mut fields = line.splitn(6, ' ');
    let mut field = || fields.next().ok_or(malformed);
    let page = number(field()?, "a page number is invalid")?;
    let fileindex = number(field()?, "a file index is invalid")?;
    let xres = field()?.to_owned();
    let sha1 = Some(field()?).filter(|&sha1| sha1 != "unknown");
    let (filetype, name) = (field()?, field()?);

    let safe = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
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
    const HEADER: &str =
        "GID 77\nFILECOUNT 2\nMINXRES 780\nTITLE  A \"test\":  gallery? \nSTRANGER 1";
    const ONE_FILE: &str = "1 1 org unknown jpg a";

    fn meta(header: &str, files: &[&str]) -> String {
        let listed: String = files.iter().map(|file| format!("\n{file}")).collect();
        let dlhash = sha1_hex(&format!("{KEY}{listed}"));
        format!("{header}\nDLHASH {dlhash}\nFILELIST{listed}\n\nINFORMATION\nTitle: x\n\nTags: y\n")
    }

    #[test]
    fn parses_sections_and_checks_the_hash() {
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

        let tampered = meta(HEADER, &FILES).replace("1 500 org", "1 999 org");
        assert_eq!(parse(&tampered, KEY), Err(MetaError::HashMismatch));
        assert_eq!(
            parse(&meta(HEADER, &FILES), "WRONGKEY012345678901"),
            Err(MetaError::HashMismatch)
        );
        assert_eq!(MetaError::HashMismatch.to_string(), "the file list does not match its hash");
    }

    #[test]
    fn rejects_malformed_metadata() {
        let base = HEADER.replace("FILECOUNT 2", "FILECOUNT 1");
        let header = |from: &str, to: &str| base.replace(from, to);
        let long_name = format!("1 500 org unknown jpg {}", "a".repeat(251));
        let malformed = "a line of the file list is malformed";
        let bad_files = [
            (malformed, "1"),
            (malformed, "1 500 org"),
            (malformed, "1 500 org unknown jpg"),
            ("a page number is invalid", "x 500 org unknown jpg a"),
            ("a file index is invalid", "1 x org unknown jpg a"),
            ("a file type is invalid", "1 500 org unknown exe a"),
            ("a filename is invalid", "1 500 org unknown jpg ../escape"),
            ("a filename is invalid", "1 500 org unknown jpg a/b"),
            ("a filename is invalid", "1 500 org unknown jpg a..b"),
            ("a filename is invalid", "1 500 org unknown jpg "),
            ("a filename is invalid", &long_name),
        ];
        for (complaint, file) in bad_files {
            let raw = meta(&base, &[file]);
            assert_eq!(parse(&raw, KEY), Err(MetaError::Malformed(complaint)), "{file}");
        }

        let header_cases = [
            (header("GID 77", "GID abc"), "the gallery ID is not a number"),
            (header("FILECOUNT 1", "FILECOUNT abc"), "the file count is not a number"),
            (header("MINXRES 780", "MINXRES bad"), "the resolution is invalid"),
            (header("GID 77\n", ""), "the header is incomplete"),
            (header("FILECOUNT 1\n", ""), "the header is incomplete"),
            (header("MINXRES 780\n", ""), "the header is incomplete"),
            (header("TITLE  A \"test\":  gallery? \n", ""), "the header is incomplete"),
            (header("GID 77", "GID 0"), "the file list is incomplete"),
            (header("FILECOUNT 1", "FILECOUNT 0"), "the file list is incomplete"),
            (header("FILECOUNT 1", "FILECOUNT 2"), "the file list is incomplete"),
        ];
        for (header, complaint) in header_cases {
            let raw = meta(&header, &[ONE_FILE]);
            assert_eq!(parse(&raw, KEY), Err(MetaError::Malformed(complaint)), "{header}");
        }
        assert_eq!(
            parse(&meta(HEADER, &FILES[..1]), KEY),
            Err(MetaError::Malformed("the file list is incomplete"))
        );

        let bad_hash =
            "GID 1\nFILECOUNT 1\nMINXRES org\nDLHASH short\nFILELIST\n1 1 org unknown jpg a";
        assert_eq!(
            parse(bad_hash, KEY),
            Err(MetaError::Malformed("the hash of the file list is invalid"))
        );
    }

    #[test]
    fn directory_name_respects_utf16_budget() {
        let titled = |title: &str, minxres: &str| Gallery {
            gid: 1234,
            minxres: minxres.to_owned(),
            title: title.to_owned(),
            files: Vec::new(),
            information: String::new(),
        };
        assert_eq!(titled("Title", "org").directory_name(125), "Title [1234]");
        assert_eq!(titled("Title", "780").directory_name(125), "Title [1234-780x]");
        assert_eq!(titled("Title", "780").fallback_directory_name(), "1234-780x");
        assert_eq!(
            titled("abcdefghijklmnopqrstuvwxyz", "org").directory_name(20),
            "abcdefghij... [1234]"
        );
        assert_eq!(
            titled(&"😀".repeat(20), "org").directory_name(19),
            format!("{}... [1234]", "😀".repeat(5))
        );
    }
}
