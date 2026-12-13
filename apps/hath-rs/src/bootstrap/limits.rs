//! 运行中跟着配置文件改本机的限额：每隔几秒把 --config 的文件读一遍，里面的 limit-* 变了就换上，
//! 不用重启。命令行上给的照旧压过文件；别的选项只在启动时读；文件读不懂时限额照旧。

use std::convert::Infallible;
use std::io;
use std::time::Duration;

use tracing::{info, warn};

use super::cli::Written;
use crate::http::LocalLimits;

const INTERVAL: Duration = Duration::from_secs(5);

pub(super) fn listed(limits: &[(&str, u64)]) -> String {
    let listed: Vec<_> = limits.iter().map(|(name, limit)| format!("{name}={limit}")).collect();
    if listed.is_empty() { "none".to_owned() } else { listed.join(", ") }
}

pub(super) struct Follower {
    written: Written,
    limits: LocalLimits,
    failure: Option<String>,
}

impl Follower {
    /// written 是启动时读到的配置文件，limits 是当时定下的限额：启动途中文件改了的，头一眼就跟上。
    pub(super) fn new(written: Written, limits: LocalLimits) -> Self {
        Self { written, limits, failure: None }
    }

    pub(super) async fn run(mut self, apply: impl Fn(&LocalLimits)) -> Infallible {
        loop {
            let text = tokio::fs::read_to_string(&self.written.path).await;
            if let Some(limits) = self.look(text) {
                apply(&limits);
            }
            tokio::time::sleep(INTERVAL).await;
        }
    }

    /// 文件现在读出来是 text。限额该换时给出新的；同一个毛病只说一回。
    fn look(&mut self, text: io::Result<String>) -> Option<LocalLimits> {
        let reread = self.written.reread(text);
        let path = &self.written.path;
        let (options, others) = match reread {
            Ok(Some(reread)) => reread,
            Ok(None) => {
                if self.failure.take().is_some() {
                    info!("{path} reads as it did before; nothing changes.");
                }
                return None;
            }
            Err(failure) => {
                if self.failure.as_ref() != Some(&failure) {
                    warn!("{failure}; the limits of this machine's own stay as they are.");
                    self.failure = Some(failure);
                }
                return None;
            }
        };
        self.failure = None;
        if !others.is_empty() {
            warn!(
                "Only the --limit options are followed while the client runs: what changed in {path} for {} takes effect when the client is started again.",
                others.join(", ")
            );
        }
        if options.limits == self.limits {
            if others.is_empty() {
                info!(
                    "{path} changed, but the limits of this machine's own come out as before; those given on the command line take precedence."
                );
            }
            return None;
        }
        self.limits = options.limits;
        info!(
            "Read {path} again. Limits of this machine's own, besides the server's: {}",
            listed(&options.limits_set())
        );
        Some(self.limits)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tokio::sync::mpsc;

    use super::*;
    use crate::bootstrap::cli;
    use crate::bootstrap::tests::heard;

    fn following(path: &Path, text: &str, args: &str) -> Follower {
        fs::write(path, text).unwrap();
        let config = format!("--config={}", path.display());
        let args = std::iter::once(config).chain(args.split_whitespace().map(str::to_owned));
        let (options, _) = cli::parse(args).unwrap();
        Follower::new(options.config.unwrap(), options.limits)
    }

    fn text(text: &str) -> io::Result<String> {
        Ok(text.to_owned())
    }

    #[test]
    fn a_look_gives_the_limits_only_when_they_change_and_a_broken_file_leaves_them_alone() {
        let _heard = heard();
        assert_eq!(listed(&[]), "none");
        let listed = listed(&[("--limit-connections", 200), ("--limit-upload", 5_000_000)]);
        assert_eq!(listed, "--limit-connections=200, --limit-upload=5000000");
        let dir = tempfile::tempdir().unwrap();
        let start = "port = 4443\nlimit-upload = 1000\nlimit-connections = 10\n";
        let mut follower =
            following(&dir.path().join("hath-rs.toml"), start, "--limit-connections=50");
        let limits =
            |connections, upload| LocalLimits { connections, upload, ..Default::default() };
        assert_eq!(follower.limits, limits(50, 1000));

        // 没变、只动了注释和空白：什么也不做
        assert_eq!(follower.look(text(start)), None);
        assert_eq!(follower.look(text(&format!("# 白天\n{start}\n"))), None);
        // 文件里的限额变了就换；命令行上给的那一项不跟着文件走
        let lowered =
            "limit_upload = 500\nlimit-connections = 20\nlimit-upload-per-connection = 1\n";
        let lower = LocalLimits { upload_per_connection: 1, ..limits(50, 500) };
        assert_eq!(follower.look(text(lowered)), Some(lower));
        assert_eq!(follower.look(text(lowered)), None);
        assert_eq!(follower.look(text(&lowered.replace("= 20", "= 30"))), None);
        // 一项从文件里拿掉就是不限；别的选项变了不管（只提醒）
        assert_eq!(follower.look(text("port = 5555\nenable-h3 = true\n")), Some(limits(50, 0)));
        assert_eq!(follower.look(text("port = 4443\nenable-h3 = true\n")), None);

        // 读不懂的文件：说一回缘故（不照抄值，里面可能有密码），限额照旧
        for broken in [
            "limit-upload = \n",
            "limit-upload = \"fast\"\n",
            "limit-uplaod = 2000\n",
            "limit-upload = 2000\ndisable-ip-origin-check = true\n",
            "proxy = socks5://user:hunter2@127.0.0.1:1080\n",
        ] {
            assert_eq!(follower.look(text(broken)), None, "{broken}");
            let said = follower.failure.clone().unwrap();
            assert!(said.contains(" cannot be used (") && !said.contains("hunter2"), "{said}");
            assert_eq!(follower.look(text(broken)), None);
            assert_eq!(follower.failure.as_ref(), Some(&said));
        }
        assert_eq!(follower.look(Err(io::ErrorKind::NotFound.into())), None);
        assert!(follower.failure.as_ref().unwrap().contains("not found"));
        assert_eq!(follower.limits, limits(50, 0));
        // 改回原样：照旧；改好了：跟上，而且是同上回读懂的那一份比
        assert_eq!(follower.look(text("port = 4443\nenable-h3 = true\n")), None);
        assert_eq!(follower.failure, None);
        assert_eq!(follower.look(text("limit-upload = \n")), None);
        assert_eq!(follower.look(text("limit-upload = 3000\n")), Some(limits(50, 3000)));
        assert_eq!(follower.failure, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_file_is_read_at_once_and_again_every_few_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hath-rs.toml");
        let follower = following(&path, "limit-upload = 1000\n", "");
        // 启动之后、开始跟之前改的，头一眼就看到
        fs::write(&path, "limit-upload = 2000\n").unwrap();
        let (seen, mut changes) = mpsc::unbounded_channel();
        let running = tokio::spawn(follower.run(move |limits| seen.send(limits.upload).unwrap()));
        let start = tokio::time::Instant::now();
        assert_eq!((changes.recv().await, start.elapsed()), (Some(2000), Duration::ZERO));
        fs::write(&path, "limit-upload = 3000\n").unwrap();
        assert_eq!((changes.recv().await, start.elapsed()), (Some(3000), INTERVAL));
        running.abort();
    }
}
