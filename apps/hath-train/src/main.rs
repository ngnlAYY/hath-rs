//! `hath-rs` 发布构建的本机回环 PGO 训练负载（由 `mise run build` 调用）。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod backend;
mod identity;
mod stock;
mod visitor;

use std::{
    error::Error,
    fs, io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
};
use std::{process::ExitCode, sync::Arc, time::Duration};

use hath_protocol::sign::Credentials;
use tokio::{process::Command, time::timeout};

use self::{backend::Backend, stock::Stock, visitor::Site};

pub(crate) type Failure = Box<dyn Error + Send + Sync>;

const ID: u32 = 1;
const KEY: &str = "hathtrainhathtrain00";
const TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(client), None) = (args.next(), args.next()) else {
        eprintln!("usage: hath-train <instrumented hath-rs>");
        return ExitCode::FAILURE;
    };
    let res = async {
        let client = Path::new(&client)
            .canonicalize()
            .map_err(|e| format!("{}: {e}", client.to_string_lossy()))?;
        let home = tempfile::tempdir()?;
        let out = drill(&client, home.path()).await;
        if out.is_err() {
            let said = fs::read_to_string(home.path().join("client.out")).unwrap_or_default();
            let lines: Vec<&str> = said.lines().collect();
            lines[lines.len().saturating_sub(20)..].iter().for_each(|l| eprintln!("hath-rs: {l}"));
        }
        out
    }
    .await;
    if let Err(err) = res {
        eprintln!("hath-train: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn drill(client: &Path, home: &Path) -> Result<(), Failure> {
    let creds = Credentials::new(ID, KEY).ok_or("the training credentials are malformed")?;
    let stock = Stock::lay_in(&home.join("cache"))?;
    let id = identity::issue(KEY)?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?.port();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let site = Arc::new(Site {
        address,
        trusted: id.certificate,
        files: stock.files.clone(),
        key: KEY.into(),
    });
    let backend = Backend::open(creds, port, stock, id.p12).await?;

    let said = fs::File::create(home.join("client.out"))?;
    let mut child = Command::new(client)
        .current_dir(home)
        .env("HATH_CLIENT_ID", ID.to_string())
        .env("HATH_CLIENT_KEY", KEY)
        .args(["--enable-h3", "--rpc-server-ip=127.0.0.1"])
        .arg(format!("--rpc-server-port={}", backend.port()))
        .stdout(said.try_clone()?)
        .stderr(said)
        .kill_on_drop(true)
        .spawn()?;
    tokio::select! {
        s = timeout(TIMEOUT, backend.started()) => { s.map_err(|_| "client start timed out")?; }
        g = child.wait() => return Err(format!("client exited early: {}", g?).into()),
    }
    let mut visits = visitor::visit(&site, child.id()).await?;
    visits.extend(child.id().and_then(peak_memory));
    stop(&child)?;
    let status = timeout(TIMEOUT, child.wait()).await.map_err(|_| "client stop timed out")??;
    if !status.success() {
        return Err(format!("the client ended badly: {status}").into());
    }
    visits.iter().for_each(|line| println!("hath-train: {line}"));
    Ok(())
}

fn peak_memory(pid: u32) -> Option<String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:"))?;
    Some(format!("client peak memory: {}", peak.trim()))
}

#[cfg(unix)]
fn stop(client: &tokio::process::Child) -> io::Result<()> {
    use rustix::process::{Pid, Signal, kill_process};
    let pid = client.id().and_then(|id| i32::try_from(id).ok()).and_then(Pid::from_raw);
    Ok(kill_process(
        pid.ok_or_else(|| io::Error::other("the client is already gone"))?,
        Signal::TERM,
    )?)
}

#[cfg(not(unix))]
fn stop(_: &tokio::process::Child) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "stopping the client takes a Unix signal"))
}
