//! `hath-rs` 发布构建的本机回环 PGO 训练负载（由 `mise run build` 调用）。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod backend;
mod identity;
mod stock;
mod visitor;

use std::{
    error::Error,
    ffi::OsString,
    fs, io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use hath_protocol::sign::Credentials;
use tokio::{
    process::{Child, Command},
    time::timeout,
};

use self::{backend::Backend, stock::Stock, visitor::Site};

pub(crate) type Failure = Box<dyn Error + Send + Sync>;

const ID: u32 = 1;
const KEY: &str = "hathtrainhathtrain00";
const TIMEOUT: Duration = Duration::from_secs(60);
const TAIL: usize = 20;

#[tokio::main]
async fn main() -> ExitCode {
    let Some(client) = client_arg(std::env::args_os().skip(1)) else {
        eprintln!("usage: hath-train <instrumented hath-rs>");
        return ExitCode::FAILURE;
    };
    match run(&client).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hath-train: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 命令行上恰好一个参数：插了桩的 hath-rs。
fn client_arg(mut args: impl Iterator<Item = OsString>) -> Option<OsString> {
    args.next().filter(|_| args.next().is_none())
}

async fn run(client: &OsString) -> Result<(), Failure> {
    let client = Path::new(client)
        .canonicalize()
        .map_err(|e| format!("{}: {e}", client.to_string_lossy()))?;
    let home = tempfile::tempdir()?;
    let out = drill(&client, home.path()).await;
    if out.is_err() {
        let said = fs::read_to_string(home.path().join("client.out")).unwrap_or_default();
        for line in last_lines(&said) {
            eprintln!("hath-rs: {line}");
        }
    }
    out
}

fn last_lines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = text.lines().collect();
    lines.drain(..lines.len().saturating_sub(TAIL));
    lines
}

async fn drill(client: &Path, home: &Path) -> Result<(), Failure> {
    let creds = Credentials::new(ID, KEY).ok_or("the training credentials are malformed")?;
    let stock = Stock::lay_in(&home.join("cache"))?;
    let id = identity::issue(KEY)?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?.port();
    let site = Arc::new(Site {
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        trusted: id.certificate,
        files: stock.files.clone(),
        key: KEY.into(),
    });
    let backend = Backend::open(creds, port, stock, id.p12).await?;
    let mut child = spawn_client(client, home, backend.port)?;
    let lines = supervise(&mut child, backend.started(), |pid| visitor::visit(&site, pid)).await?;
    for line in lines {
        println!("hath-train: {line}");
    }
    Ok(())
}

/// 拉起客户端：输出落在 `home/client.out`，退出时由 tokio 兜底杀掉。
fn spawn_client(client: &Path, home: &Path, rpc_port: u16) -> Result<Child, Failure> {
    let said = fs::File::create(home.join("client.out"))?;
    Ok(Command::new(client)
        .current_dir(home)
        .env("HATH_CLIENT_ID", ID.to_string())
        .env("HATH_CLIENT_KEY", KEY)
        .args(["--enable-h3", "--rpc-server-ip=127.0.0.1"])
        .arg(format!("--rpc-server-port={rpc_port}"))
        .stdout(said.try_clone()?)
        .stderr(said)
        .kill_on_drop(true)
        .spawn()?)
}

/// 等客户端报告启动完成（它中途退出即失败），做完 `work`（得到客户端的 pid），再让它优雅退出。
async fn supervise<Fut>(
    child: &mut Child,
    started: impl Future<Output = ()>,
    work: impl FnOnce(Option<u32>) -> Fut,
) -> Result<Vec<String>, Failure>
where
    Fut: Future<Output = Result<Vec<String>, Failure>>,
{
    tokio::select! {
        s = timeout(TIMEOUT, started) => { s.map_err(|_| "client start timed out")?; }
        g = child.wait() => return Err(format!("client exited early: {}", g?).into()),
    }
    let pid = child.id();
    let mut lines = work(pid).await?;
    let status = pid.and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok());
    lines.extend(status.as_deref().and_then(peak_from));
    stop(child)?;
    let status = timeout(TIMEOUT, child.wait()).await.map_err(|_| "client stop timed out")??;
    if !status.success() {
        return Err(format!("the client ended badly: {status}").into());
    }
    Ok(lines)
}

/// 取 `/proc/{pid}/status` 里的内存峰值（VmHWM）一行。
fn peak_from(status: &str) -> Option<String> {
    let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:"))?;
    Some(format!("client peak memory: {}", peak.trim()))
}

#[cfg(unix)]
fn stop(client: &Child) -> io::Result<()> {
    use rustix::process::{Pid, Signal, kill_process};
    let pid = client.id().and_then(|id| i32::try_from(id).ok()).and_then(Pid::from_raw);
    Ok(kill_process(
        pid.ok_or_else(|| io::Error::other("the client is already gone"))?,
        Signal::TERM,
    )?)
}

#[cfg(not(unix))]
fn stop(_: &Child) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "stopping the client takes a Unix signal"))
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener as Listener;

    use super::*;

    #[test]
    fn argument_log_tail_and_peak_memory_parse() {
        let args = |v: &[&str]| client_arg(v.iter().map(OsString::from));
        assert_eq!(args(&["a"]), Some("a".into()));
        assert_eq!((args(&[]), args(&["a", "b"])), (None, None));

        let text: String = (0..25).map(|n| format!("{n}\n")).collect();
        let tail = last_lines(&text);
        assert_eq!((tail.len(), tail[0], tail[TAIL - 1]), (TAIL, "5", "24"));
        assert_eq!(last_lines("only\n"), ["only"]);

        let status = "Name:\tx\nVmHWM:\t  123 kB\nVmRSS:\t 1 kB\n";
        assert_eq!(peak_from(status).as_deref(), Some("client peak memory: 123 kB"));
        assert_eq!(peak_from("Name:\tx\n"), None);
    }

    /// 写一个假客户端：先设好 TERM 的处理，再向第三个参数里的端口报一次启动完成。
    #[cfg(unix)]
    fn fake_client(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let head = "#!/bin/bash\ntrap '' PIPE\nport=${3#--rpc-server-port=}\n";
        fs::write(&path, format!("{head}{body}")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    // 假客户端的脚本都在这一个测试里依次建、依次跑：别的线程在写文件时 fork，会让 exec 撞上 ETXTBSY。
    #[cfg(unix)]
    #[tokio::test]
    async fn supervised_client_start_work_and_stop() {
        const START: &str = "exec 3<>/dev/tcp/127.0.0.1/$port\nprintf 'GET /15/rpc?act=client_start HTTP/1.1\\r\\n\\r\\n' >&3\n";
        let dir = tempfile::tempdir().unwrap();
        let serving = format!("trap 'exit 0' TERM\n{START}while :; do sleep 0.05; done\n");
        let killed = format!("{START}exec sleep 1000\n");
        let (serving, killed) = (
            fake_client(dir.path(), "serving", &serving),
            fake_client(dir.path(), "killed", &killed),
        );
        let early = fake_client(dir.path(), "early", "echo boom\nexit 3\n");

        // 报告了启动完成、做完事、被 TERM 后正常退出。
        let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut child = spawn_client(&serving, dir.path(), port).unwrap();
        let lines =
            supervise(&mut child, async { drop(listener.accept().await) }, |pid| async move {
                assert!(pid.is_some());
                Ok(vec!["worked".into()])
            })
            .await
            .unwrap();
        assert_eq!(lines[0], "worked");
        assert!(lines[1].starts_with("client peak memory: "), "{lines:?}");

        // 没有处理 TERM：被信号杀掉算没有好好退出；干活出错则原样报出。
        let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut child = spawn_client(&killed, dir.path(), port).unwrap();
        let err = supervise(&mut child, async { drop(listener.accept().await) }, |_| async {
            Ok(Vec::new())
        })
        .await
        .unwrap_err();
        assert!(err.to_string().starts_with("the client ended badly: "), "{err}");
        let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut child = spawn_client(&killed, dir.path(), port).unwrap();
        let err = supervise(&mut child, async { drop(listener.accept().await) }, |_| async {
            Err::<Vec<String>, Failure>("no luck".into())
        })
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "no luck");

        // 启动完成之前就退出，或者根本不存在。
        let err = run(&early.into_os_string()).await.unwrap_err().to_string();
        assert_eq!(err, "client exited early: exit status: 3");
        let err = run(&dir.path().join("missing").into_os_string()).await.unwrap_err();
        assert!(err.to_string().contains("missing: "), "{err}");

        // 整条流程：假客户端报了启动完成，但回环上没有站点，访客失败。
        let home = tempfile::tempdir().unwrap();
        let err = drill(&serving, home.path()).await.unwrap_err().to_string();
        assert!(err.starts_with("TLS 1.3, sessions resumed: "), "{err}");
    }
}
