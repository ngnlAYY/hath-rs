//! 训练用的文件。内容是随机的，名字照 H@H 的规矩从内容里来。一批放进客户端的缓存；一批只有
//! 上游有，头一回被要到时客户端得去取来，此后也在缓存里了。

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::Path;

use hath_protocol::hvfile::HvFile;
use hath_protocol::sign::sha1_hex;

/// 放进缓存的文件：每种大小（字节）各几个。平常发得最多的是几百 KiB 的图，原图有几 MiB 的。
/// 连同下面那一批，全部取一遍平均每个请求 1 MiB 上下：握手和发数据这两样活的比例同平常差不多。
const CACHED: [(usize, usize); 5] =
    [(4 << 10, 4), (128 << 10, 4), (512 << 10, 4), (2 << 20, 2), (8 << 20, 1)];

/// 只有上游有的文件：大小（字节）和个数。
const UPSTREAM: (usize, usize) = (1 << 20, 16);

/// 训练用的全部文件。
pub(crate) struct Stock {
    /// 访客会来要的文件，缓存里有的没有的都在内。
    pub(crate) files: Vec<HvFile>,
    /// 缓存里没有的那些的内容，按 fileid 找。
    pub(crate) upstream: HashMap<String, String>,
}

impl Stock {
    /// 造出这批文件，该进缓存的放到 cache_dir 里各自的位置上。
    pub(crate) fn lay_in(cache_dir: &Path) -> io::Result<Self> {
        let mut stock = Self { files: Vec::new(), upstream: HashMap::new() };
        for (size, count) in CACHED {
            for _ in 0..count {
                let (file, content) = make(size)?;
                let path = file.local_path(cache_dir);
                if let Some(directory) = path.parent() {
                    fs::create_dir_all(directory)?;
                }
                fs::write(path, content)?;
                stock.files.push(file);
            }
        }
        let (size, count) = UPSTREAM;
        for _ in 0..count {
            let (file, content) = make(size)?;
            stock.upstream.insert(file.to_string(), content);
            stock.files.push(file);
        }
        Ok(stock)
    }

    /// 这些文件占的 static range，照服务器下发设置时的写法。
    pub(crate) fn static_ranges(&self) -> String {
        let ranges: BTreeSet<u16> = self.files.iter().map(HvFile::static_range).collect();
        let ranges: Vec<String> = ranges.iter().map(|range| format!("{range:04x}")).collect();
        ranges.join(";")
    }
}

/// 一个 size 字节的文件：随机的内容，和照内容起的名字。
fn make(size: usize) -> io::Result<(HvFile, String)> {
    let content: String = std::iter::repeat_with(fastrand::alphanumeric).take(size).collect();
    let fileid = format!("{}-{size}-jpg", sha1_hex(&content));
    let file = HvFile::parse(&fileid).ok_or_else(|| io::Error::other("a malformed file name"))?;
    Ok((file, content))
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;

    #[test]
    fn cached_files_lie_where_the_client_looks_and_the_rest_stay_upstream() {
        let cache = tempfile::tempdir().unwrap();
        let stock = Stock::lay_in(cache.path()).unwrap();

        let cached: usize = CACHED.iter().map(|&(_, count)| count).sum();
        assert_eq!(stock.files.len(), cached + UPSTREAM.1);
        for file in &stock.files {
            let size = usize::try_from(file.size()).unwrap();
            match stock.upstream.get(&file.to_string()) {
                Some(content) => {
                    assert_eq!((content.len(), size), (UPSTREAM.0, UPSTREAM.0));
                    assert!(!file.local_path(cache.path()).exists());
                }
                None => {
                    let content = fs::read_to_string(file.local_path(cache.path())).unwrap();
                    assert_eq!(content.len(), size);
                    assert_eq!(hex_of(file), sha1_hex(&content));
                }
            }
        }
        assert_eq!(stock.upstream.len(), UPSTREAM.1);
    }

    #[test]
    fn the_static_ranges_cover_every_file() {
        let cache = tempfile::tempdir().unwrap();
        let stock = Stock::lay_in(cache.path()).unwrap();

        let mut settings = Settings::default();
        settings.apply("static_ranges", &stock.static_ranges()).unwrap();
        assert!(stock.files.iter().all(|file| settings.is_static_range(file)));
    }

    #[test]
    fn each_static_range_is_four_hex_digits_and_is_listed_once() {
        let file = |fileid: &str| HvFile::parse(fileid).unwrap();
        let files = vec![
            file("ffee000000000000000000000000000000000000-1-jpg"),
            file("00a1000000000000000000000000000000000000-1-jpg"),
            file("00a1ffffffffffffffffffffffffffffffffffff-2-png"),
        ];
        let stock = Stock { files, upstream: HashMap::new() };

        assert_eq!(stock.static_ranges(), "00a1;ffee");
    }

    /// file 的名字里写着的内容哈希。
    fn hex_of(file: &HvFile) -> String {
        file.to_string().split('-').next().unwrap().to_owned()
    }
}
