//! 缓存文件标识 (fileid) 的解析与格式化，对应官方客户端的 HVFile。

use std::fmt;
use std::path::{Path, PathBuf};

/// 图库系统允许的文件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    /// JPEG。
    Jpg,
    /// PNG。
    Png,
    /// GIF。
    Gif,
    /// MP4。
    Mp4,
    /// WebM。
    Wbm,
    /// WebP。
    Wbp,
    /// AVIF。
    Avf,
    /// JPEG XL。
    Jxl,
}

impl FileType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "jpg" => Self::Jpg,
            "png" => Self::Png,
            "gif" => Self::Gif,
            "mp4" => Self::Mp4,
            "wbm" => Self::Wbm,
            "wbp" => Self::Wbp,
            "avf" => Self::Avf,
            "jxl" => Self::Jxl,
            _ => return None,
        })
    }

    /// fileid 里使用的三字母类型名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jpg => "jpg",
            Self::Png => "png",
            Self::Gif => "gif",
            Self::Mp4 => "mp4",
            Self::Wbm => "wbm",
            Self::Wbp => "wbp",
            Self::Avf => "avf",
            Self::Jxl => "jxl",
        }
    }

    /// 发送该类型文件时的 Content-Type。
    pub fn mime(self) -> &'static str {
        match self {
            Self::Jpg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Mp4 => "video/mp4",
            Self::Wbm => "video/webm",
            Self::Wbp => "image/webp",
            Self::Avf => "image/avif",
            Self::Jxl => "image/jxl",
        }
    }
}

/// 一个缓存文件的身份：内容的 SHA-1、字节数、可选的分辨率和类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HvFile {
    hash: [u8; 20],
    size: u32,
    xres: u32,
    yres: u32,
    kind: FileType,
}

impl HvFile {
    /// 解析 fileid；格式不合规时返回 None。
    pub fn parse(fileid: &str) -> Option<Self> {
        let mut parts = fileid.split('-');
        let (hash, size, third) = (parts.next()?, parts.next()?, parts.next()?);
        let (xres, yres, kind) = match parts.next() {
            None => (0, 0, third),
            Some(yres) => {
                let kind = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                (decimal(third, 5)?, decimal(yres, 5)?, kind)
            }
        };
        Some(Self {
            hash: parse_hash(hash)?,
            size: decimal(size, 10)?,
            xres,
            yres,
            kind: FileType::parse(kind)?,
        })
    }

    /// 文件内容的 SHA-1。
    pub fn hash(&self) -> &[u8; 20] {
        &self.hash
    }

    /// 文件的字节数。
    pub fn size(&self) -> u32 {
        self.size
    }

    /// 文件的类型。
    pub fn kind(&self) -> FileType {
        self.kind
    }

    /// 所属的 static range：哈希的前 16 位，即十六进制的前 4 位。
    pub fn static_range(&self) -> u16 {
        u16::from_be_bytes([self.hash[0], self.hash[1]])
    }

    /// 在缓存目录中的位置：{cache_dir}/{哈希第 1-2 位}/{哈希第 3-4 位}/{fileid}。
    pub fn local_path(&self, cache_dir: &Path) -> PathBuf {
        let mut buf = [0u8; 80];
        let fileid = self.encode(&mut buf);
        let mut path = PathBuf::with_capacity(cache_dir.as_os_str().len() + fileid.len() + 7);
        path.push(cache_dir);
        path.push(&fileid[0..2]);
        path.push(&fileid[2..4]);
        path.push(fileid);
        path
    }

    fn encode<'a>(&self, buf: &'a mut [u8; 80]) -> &'a str {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0;
        for &b in &self.hash {
            buf[pos] = HEX[usize::from(b >> 4)];
            buf[pos + 1] = HEX[usize::from(b & 0x0f)];
            pos += 2;
        }
        push_dash_u32(buf, &mut pos, self.size);
        if self.xres > 0 {
            push_dash_u32(buf, &mut pos, self.xres);
            push_dash_u32(buf, &mut pos, self.yres);
        }
        buf[pos] = b'-';
        pos += 1;
        let kind = self.kind.as_str().as_bytes();
        buf[pos..pos + kind.len()].copy_from_slice(kind);
        pos += kind.len();
        std::str::from_utf8(&buf[..pos]).unwrap_or_default()
    }
}

fn push_dash_u32(buf: &mut [u8], pos: &mut usize, mut n: u32) {
    buf[*pos] = b'-';
    *pos += 1;
    let start = *pos;
    loop {
        buf[*pos] = b'0' + (n % 10) as u8;
        *pos += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf[start..*pos].reverse();
}

/// 规范化的 fileid。与官方客户端一样，xres 为 0 时输出三段式。
impl fmt::Display for HvFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 80];
        f.write_str(self.encode(&mut buf))
    }
}

/// 是否全部由小写十六进制字符组成。
pub fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_hash(s: &str) -> Option<[u8; 20]> {
    if s.len() != 40 || !is_lower_hex(s) {
        return None;
    }
    let mut hash = [0u8; 20];
    hex::decode_to_slice(s, &mut hash).ok()?;
    Some(hash)
}

fn decimal(s: &str, max_len: usize) -> Option<u32> {
    if s.is_empty() || s.len() > max_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|&n: &u32| n <= i32::MAX.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_exposes_decoded_bytes() {
        let f = HvFile::parse("00112233445566778899aabbccddeeff00112233-1-jpg").unwrap();
        assert_eq!(
            f.hash(),
            &[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff, 0x00, 0x11, 0x22, 0x33,
            ]
        );
    }
}
