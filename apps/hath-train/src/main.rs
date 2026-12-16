//! `hath-rs` 发布构建的本机回环 PGO 训练负载（`mise run build` 调用，不进发行镜像）。用法：
//! `hath-train <插了桩的 hath-rs>`：拉起客户端向本机的假服务器注册（限时 60 秒），五类访客各 4 路并发
//! 取遍文件（共 2,000+ 请求、约 2 GiB），再让它优雅退出（限时 60 秒）以写出剖面。没练到的：非本地限速、
//! 防洪、TLS 回源、画廊下载、大缓存清点与测速命令。
//!
//! 全部成功后才往 stdout 打印，每行以 `hath-train: ` 开头：每类访客一行（请求数、MiB、续用的握手数、
//! 用时，及客户端在这一类上的 user + system CPU 毫秒），末行是客户端收尾时的内存峰值（`VmHWM`），读不到
//! `/proc` 时省去这两样。任一步或字节校验失败、“会话复用”一类没有续用过握手，先转述客户端临时目录下
//! `client.out` 的末 20 行（`hath-rs: ` 开头），再往 stderr 报错（`hath-train: ` 开头）退出。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![forbid(unsafe_code)]

mod backend;
mod visitor;

use std::{
    error::Error,
    ffi::OsString,
    fs,
    net::{Ipv4Addr, TcpListener},
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use hath_protocol::sign::Credentials;
use rustix::process::{Pid, Signal, kill_process};
use tokio::{
    process::{Child, Command},
    time::timeout,
};

use self::{backend::Backend, visitor::Site};

pub(crate) type Failure = Box<dyn Error + Send + Sync>;

const ID: u32 = 1;
const KEY: &str = "hathtrainhathtrain00";
const TIMEOUT: Duration = Duration::from_secs(60);
const TAIL: usize = 20;

#[tokio::main]
async fn main() -> ExitCode {
    run(&std::env::args_os().skip(1).collect::<Vec<_>>()).await
}

/// 命令行上恰好一个参数：插了桩的 hath-rs。
async fn run(args: &[OsString]) -> ExitCode {
    let [client] = args else {
        eprintln!("usage: hath-train <instrumented hath-rs>");
        return ExitCode::FAILURE;
    };
    match drill(Path::new(client)).await {
        Ok(lines) => {
            for line in lines {
                println!("hath-train: {line}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("hath-train: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn drill(client: &Path) -> Result<Vec<String>, Failure> {
    let client = client.canonicalize().map_err(|e| format!("{}: {e}", client.display()))?;
    let home = tempfile::tempdir()?;
    let home = home.path();
    let creds = Credentials::new(ID, KEY).ok_or("the training credentials are malformed")?;
    let (files, upstream) = backend::lay_in(&home.join("cache"))?;
    let (trusted, p12) = visitor::identity(KEY)?;
    let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let backend = Backend::open(creds, address.port(), &files, upstream, p12).await?;
    let site = Arc::new(Site { address, trusted, files, key: KEY.into() });
    let mut child = spawn_client(&client, home, backend.port)?;
    let visit = |pid| visitor::visit(&site, visitor::manners(), pid);
    let lines = supervise(&mut child, backend.ready.notified(), visit).await;
    if lines.is_err() {
        let said = fs::read_to_string(home.join("client.out")).unwrap_or_default();
        for line in said.lines().skip(said.lines().count().saturating_sub(TAIL)) {
            eprintln!("hath-rs: {line}");
        }
    }
    lines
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

/// 等客户端报告启动完成（它中途退出即失败），做完 `work`（得到客户端的 pid），记下它的内存峰值，
/// 再用 SIGTERM 让它优雅退出。
async fn supervise(
    child: &mut Child,
    started: impl Future<Output = ()>,
    work: impl AsyncFnOnce(Option<u32>) -> Result<Vec<String>, Failure>,
) -> Result<Vec<String>, Failure> {
    tokio::select! {
        s = timeout(TIMEOUT, started) => s.or(Err("client start timed out"))?,
        g = child.wait() => return Err(format!("client exited early: {}", g?).into()),
    }
    let pid = child.id();
    let mut lines = work(pid).await?;
    let status = pid.and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok());
    let peak = status.as_deref().and_then(|s| s.lines().find_map(|l| l.strip_prefix("VmHWM:")));
    lines.extend(peak.map(|peak| format!("client peak memory: {}", peak.trim())));
    let pid = pid.and_then(|id| i32::try_from(id).ok()).and_then(Pid::from_raw);
    kill_process(pid.ok_or("the client is already gone")?, Signal::TERM)?;
    let status = timeout(TIMEOUT, child.wait()).await.or(Err("client stop timed out"))??;
    if !status.success() {
        return Err(format!("the client ended badly: {status}").into());
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tokio::net::TcpListener as Listener;

    use super::*;

    // 假客户端的脚本都在这一个测试里依次建、依次跑：别的线程在写文件时 fork，会让 exec 撞上 ETXTBSY。
    #[tokio::test]
    async fn supervised_client_start_work_and_stop() {
        // 向第三个参数里的端口报一次启动完成。
        const START: &str = "exec 3<>/dev/tcp/127.0.0.1/${3#--rpc-server-port=}\nprintf 'GET /15/rpc?act=client_start HTTP/1.1\\r\\n\\r\\n' >&3\n";
        let dir = tempfile::tempdir().unwrap();
        let fake = |name: &str, body: &str| {
            let path = dir.path().join(name);
            fs::write(&path, format!("#!/bin/bash\ntrap '' PIPE\n{body}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let serving = format!("echo up\ntrap 'exit 0' TERM\n{START}while :; do sleep 0.05; done\n");
        let serving = fake("serving", &serving);
        let killed = fake("killed", &format!("{START}exec sleep 1000\n"));
        let early = fake("early", "exit 3\n");
        let watch = async |client: &Path| {
            let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut child = spawn_client(client, dir.path(), port).map_err(|e| e.to_string())?;
            let started = async { drop(listener.accept().await) };
            let lines = supervise(&mut child, started, |_| async { Ok(vec!["worked".into()]) });
            lines.await.map_err(|e| e.to_string())
        };

        // 报告了启动完成、做完事、被 TERM 后正常退出；没有处理 TERM、被信号杀掉的算没有好好退出。
        let lines = watch(&serving).await.unwrap();
        assert!(lines[0] == "worked" && lines[1].starts_with("client peak memory: "), "{lines:?}");
        assert!(watch(&killed).await.unwrap_err().starts_with("the client ended badly: "));
        assert_eq!(watch(&early).await.unwrap_err(), "client exited early: exit status: 3");
        assert_eq!(watch(dir.path()).await.unwrap_err(), "Permission denied (os error 13)");

        // 整条流程：参数不对；客户端不存在；假客户端报了启动完成，但回环上没有站点，访客失败。
        assert_eq!(run(&[]).await, ExitCode::FAILURE);
        assert_eq!(run(&[dir.path().join("missing").into()]).await, ExitCode::FAILURE);
        let err = drill(&serving).await.unwrap_err().to_string();
        assert!(err.starts_with("TLS 1.3, sessions resumed: "), "{err}");
    }
}
