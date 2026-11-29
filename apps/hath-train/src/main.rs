//! hath-rs 发布构建的训练负载。按剖面优化（PGO）的构建要先看程序平常是怎么干活的：这里起一个
//! 插了桩的 hath-rs，让它向本机上假的 H@H 服务器登录、开张，再扮成访客照平常的样子来取文件，
//! 最后叫它正常收工——剖面是它退出时写下的。
//!
//! 哪一步不成都以失败退出：照着没练成的剖面去优化，不如不构建。
//!
//! 用法：hath-train <插了桩的 hath-rs>。mise.toml 的 build 任务用的就是它。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod backend;
mod identity;
mod stock;
mod visitor;

use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use hath_protocol::sign::Credentials;
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process};
use tokio::process::{Child, Command};
use tokio::time::timeout;

use self::backend::Backend;
use self::stock::Stock;
use self::visitor::Site;

/// 训练中出的岔子：只用来告诉人是哪一步、为什么。
pub(crate) type Failure = Box<dyn Error + Send + Sync>;

/// 假的客户端身份：只有这里的假服务器认它。
const ID: u32 = 1;
const KEY: &str = "hathtrainhathtrain00";

/// 客户端从启动到开张，最多等这么久。
const STARTUP: Duration = Duration::from_secs(60);

/// 客户端收工最多等这么久：没有请求在处理时它要五到七秒。
const SHUTDOWN: Duration = Duration::from_secs(60);

/// 客户端打到控制台上的话收在它工作目录下的这个文件里：每个请求一行，平常用不着看。
const SAID: &str = "client.out";

/// 训练不成时，把客户端最后说的这么多行拿给人看。
const SAID_TAIL: usize = 20;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(client), None) = (args.next(), args.next()) else {
        eprintln!("usage: hath-train <instrumented hath-rs>");
        return ExitCode::FAILURE;
    };
    match train(Path::new(&client)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("hath-train: {failure}");
            ExitCode::FAILURE
        }
    }
}

/// 把 client 这个程序练一遍。
async fn train(client: &Path) -> Result<(), Failure> {
    // 客户端的工作目录要换，程序的路径得先认准
    let client = client.canonicalize().map_err(|error| format!("{}: {error}", client.display()))?;
    // 客户端的工作目录：缓存、日志、临时文件都落在这里，练完就删
    let home = tempfile::tempdir()?;
    let trained = drill(&client, home.path()).await;
    if trained.is_err() {
        // 还没走到起客户端那一步的话，没有这个文件，也就没有可看的
        let said = fs::read_to_string(home.path().join(SAID)).unwrap_or_default();
        let lines: Vec<&str> = said.lines().collect();
        for line in &lines[lines.len().saturating_sub(SAID_TAIL)..] {
            eprintln!("hath-rs: {line}");
        }
    }
    trained
}

/// 在 home 这个目录里起 client，让访客来过，再叫它收工。
async fn drill(client: &Path, home: &Path) -> Result<(), Failure> {
    let credentials = Credentials::new(ID, KEY).ok_or("the training credentials are malformed")?;
    let stock = Stock::lay_in(&home.join("cache"))?;
    let identity = identity::issue(KEY)?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()?));
    let site = Arc::new(Site {
        address,
        trusted: identity.certificate,
        files: stock.files.clone(),
        key: KEY.to_owned(),
    });
    let backend = Backend::open(credentials, address.port(), stock, identity.p12).await?;

    let said = File::create(home.join(SAID))?;
    let mut client = Command::new(client)
        .current_dir(home)
        .env("HATH_CLIENT_ID", ID.to_string())
        .env("HATH_CLIENT_KEY", KEY)
        .arg("--enable-h3")
        .arg("--rpc-server-ip=127.0.0.1")
        .arg(format!("--rpc-server-port={}", backend.port()))
        .stdout(said.try_clone()?)
        .stderr(said)
        .kill_on_drop(true)
        .spawn()?;
    tokio::select! {
        started = timeout(STARTUP, backend.started()) => {
            started.map_err(|_| "the client did not start serving in time")?;
        }
        gone = client.wait() => {
            return Err(format!("the client stopped before it started serving: {}", gone?).into());
        }
    }
    let visits = visitor::visit(&site).await?;
    stop(&client)?;
    let status =
        timeout(SHUTDOWN, client.wait()).await.map_err(|_| "the client did not stop in time")??;
    if !status.success() {
        return Err(format!("the client ended badly: {status}").into());
    }
    for line in visits {
        println!("hath-train: {line}");
    }
    Ok(())
}

/// 本机上一个眼下没有人用的端口，留给客户端。
fn free_port() -> io::Result<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?.port())
}

/// 叫 client 收工。它把手上的事收完尾、正常退出，剖面才写得出来。
#[cfg(unix)]
fn stop(client: &Child) -> io::Result<()> {
    let pid = client.id().and_then(|id| i32::try_from(id).ok()).and_then(Pid::from_raw);
    let pid = pid.ok_or_else(|| io::Error::other("the client is already gone"))?;
    Ok(kill_process(pid, Signal::TERM)?)
}

/// 叫 client 收工：没有信号的系统上办不到。
#[cfg(not(unix))]
fn stop(_: &Child) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "stopping the client takes a Unix signal"))
}
