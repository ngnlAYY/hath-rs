//! 训练用缓存与上游测试文件生成。

use std::collections::{BTreeSet, HashMap};
use std::{fs, io, path::Path};

use hath_protocol::{hvfile::HvFile, sign::sha1_hex};

/// 预置 15 个缓存文件（字节数, 个数）与 16 个 1 MiB 上游文件。
const CACHED: [(usize, usize); 5] =
    [(4 << 10, 4), (128 << 10, 4), (512 << 10, 4), (2 << 20, 2), (8 << 20, 1)];
const UPSTREAM: (usize, usize) = (1 << 20, 16);

pub(crate) struct Stock {
    pub(crate) files: Vec<HvFile>,
    pub(crate) upstream: HashMap<String, String>,
}

impl Stock {
    pub(crate) fn lay_in(cache_dir: &Path) -> io::Result<Self> {
        let mut stock = Self { files: Vec::new(), upstream: HashMap::new() };
        for (size, count) in CACHED {
            for _ in 0..count {
                let (file, content) = make(size)?;
                let path = file.local_path(cache_dir);
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                fs::write(path, content)?;
                stock.files.push(file);
            }
        }
        for _ in 0..UPSTREAM.1 {
            let (file, content) = make(UPSTREAM.0)?;
            stock.upstream.insert(file.to_string(), content);
            stock.files.push(file);
        }
        Ok(stock)
    }

    pub(crate) fn static_ranges(&self) -> String {
        let ranges: BTreeSet<u16> = self.files.iter().map(HvFile::static_range).collect();
        ranges.into_iter().map(|r| format!("{r:04x}")).collect::<Vec<_>>().join(";")
    }
}

fn make(size: usize) -> io::Result<(HvFile, String)> {
    let content: String = std::iter::repeat_with(fastrand::alphanumeric).take(size).collect();
    let file = HvFile::parse(&format!("{}-{size}-jpg", sha1_hex(&content)))
        .ok_or_else(|| io::Error::other("a malformed file name"))?;
    Ok((file, content))
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;

    #[test]
    fn stock_layout_and_static_ranges() {
        let cache = tempfile::tempdir().unwrap();
        let stock = Stock::lay_in(cache.path()).unwrap();
        let cached: usize = CACHED.iter().map(|&(_, c)| c).sum();
        assert_eq!((stock.files.len(), stock.upstream.len()), (cached + UPSTREAM.1, UPSTREAM.1));

        let mut settings = Settings::default();
        settings.apply("static_ranges", &stock.static_ranges()).unwrap();
        for file in &stock.files {
            assert!(settings.is_static_range(file));
            let size = usize::try_from(file.size()).unwrap();
            match stock.upstream.get(&file.to_string()) {
                Some(c) => assert!(
                    (c.len(), size) == (UPSTREAM.0, UPSTREAM.0)
                        && !file.local_path(cache.path()).exists()
                ),
                None => {
                    let c = fs::read_to_string(file.local_path(cache.path())).unwrap();
                    assert_eq!(
                        (c.len(), file.to_string().split('-').next().unwrap()),
                        (size, sha1_hex(&c).as_str())
                    );
                }
            }
        }

        let f = |s| HvFile::parse(s).unwrap();
        let dedup = Stock {
            files: vec![
                f("ffee000000000000000000000000000000000000-1-jpg"),
                f("00a1000000000000000000000000000000000000-1-jpg"),
                f("00a1ffffffffffffffffffffffffffffffffffff-2-png"),
            ],
            upstream: HashMap::new(),
        };
        assert_eq!(dedup.static_ranges(), "00a1;ffee");
    }
}
