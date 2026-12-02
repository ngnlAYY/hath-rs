//! 内置的 NAT 穿透在启动流程里的那一段：先看网站够不够得着，打洞，把公网地址告诉用户或者用户
//! 的脚本，给了网站的账号就自己把它登记到设置页上，再等服务器那边登记的端口与公网端口对上；
//! 以及请路由器转发端口。还有不启动、只把网络和网站看一遍的那一种跑法。

use std::error::Error;
use std::iter;
use std::net::SocketAddrV4;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use hath_fetch::Fetcher;
use hath_nat::{Forward, ForwardConfig, Hole, HoleConfig, Protocol, survey};
use hath_protocol::settings::Settings;
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio::process::Command;
use tracing::{info, warn};

use super::cli::Options;
#[cfg(unix)]
use super::descriptors;
use super::handshake::log_in;
use super::notice;
use super::signals::continue_requested;
use super::site::Site;
use crate::logging;

/// 穿过 NAT 的映射，和打洞时它的公网地址。
pub(super) struct Mapping {
    hole: Hole,
    public: SocketAddrV4,
}

impl Mapping {
    /// 打洞。打洞之前先看网站（site）够不够得着，够不着就不往下走：公网端口得登记到它上面的
    /// 设置页里。洞打好之后执行用户给的程序，等它结束；给了网站的账号的话，再把设置页上登记的
    /// 端口改成公网端口。
    pub(super) async fn open(
        config: HoleConfig,
        notify: Option<&Path>,
        site: &Site,
    ) -> Result<(TcpListener, Self), Box<dyn Error>> {
        site.reach().await?;
        info!("Punching a hole through the NAT...");
        let (listener, hole) = Hole::punch(config)
            .await
            .map_err(|error| format!("Could not punch a hole through the NAT: {error}"))?;
        let public = hole.public_addr();
        info!("The NAT maps local port {} to {public}", hole.local_port());
        if let Some(command) = notify {
            run(command, public).await;
        }
        site.register(public.port()).await?;
        Ok((listener, Self { hole, public }))
    }

    /// 等到服务器登记的端口与公网端口一致：在那之前它的连接测试进不来，报到也是白报。
    pub(super) async fn settle(
        &self,
        rpc: &RpcClient,
        settings: &RwLock<Settings>,
    ) -> Result<(), Box<dyn Error>> {
        let public_port = self.public.port();
        loop {
            let (host, port) = {
                let settings = settings.read();
                (settings.host_address(), settings.port)
            };
            if let Some(host) = host.filter(|host| host != self.public.ip()) {
                warn!(
                    "The server sees this client at {host}, but the NAT mapping is at {}. The server can only connect when both are the same address.",
                    self.public.ip()
                );
            }
            if port == public_port {
                return Ok(());
            }
            notice(&[
                &format!(
                    "The H@H settings page has port {port} for this client, but the NAT maps it to port {public_port}."
                ),
                &format!(
                    "Set the port to {public_port} at https://e-hentai.org/hentaiathome.php, then send SIGUSR1 to continue:"
                ),
                &format!(
                    "    kill -USR1 {}    or    docker kill --signal=USR1 <container>",
                    std::process::id()
                ),
                "Do not restart the client instead: the NAT may pick another port. The mapping is kept open in the meantime.",
                "To have it done for you, see --nat-notify-command and HATH_IPB_MEMBER_ID in --help.",
            ]);
            tokio::select! {
                () = continue_requested() => {}
                reason = self.lost() => return Err(reason.into()),
            }
            // 设置里的端口是先设置的生效：清掉它，让服务器现在的值写进来
            settings.write().port = 0;
            if !log_in(rpc).await? {
                return Err("The server no longer accepts this Client ID and Key.".into());
            }
        }
    }

    /// 映射还是打洞时的那个，才值得向服务器报到。
    pub(super) fn check(&self) -> Result<(), Box<dyn Error>> {
        let current = self.hole.public_addr();
        if current == self.public { Ok(()) } else { Err(self.changed_to(current).into()) }
    }

    /// 等到映射变了，或者没有人守着它了，返回没法继续的原因。
    pub(super) async fn lost(&self) -> String {
        match self.hole.moved(self.public).await {
            Some(current) => self.changed_to(current),
            None => "The task that keeps the NAT mapping open has stopped; the client has to be started again to punch a new hole.".to_owned(),
        }
    }

    fn changed_to(&self, current: SocketAddrV4) -> String {
        format!(
            "The NAT mapping changed from {} to {current}; the client has to be started again to register the new address.",
            self.public
        )
    }
}

/// 把这台机器的网络看一遍，说出外面的连接有哪几条路进得来；再照打洞之前的办法看一眼网站够不够
/// 得着。只看不改。说出来的那一页打在标准输出上，不进日志：要的就是它。
pub(super) async fn probe(options: &Options) -> Result<(), Box<dyn Error>> {
    info!("Looking at the network. This takes a few seconds, and changes nothing on the router...");
    let fetcher = Fetcher::new(options.image_proxy().as_deref(), options.local())?;
    let site = Site::anonymous(Arc::new(fetcher));
    // 端口用不着：只问路由器肯不肯转，不叫它转哪一个
    let (forward, hole) = (options.forward(Protocol::Tcp, 0), options.hole());
    let reached = async { site.reach().await.map_err(|error| error.to_string()) };
    let (network, reached) = tokio::join!(survey(&forward, &hole), reached);
    // 已经记下的日志先打出来，不然它们会落在这一页的中间
    logging::flush();
    print!("{network}{}", site_line(reached));
    Ok(())
}

/// 探测结果里说网站的那一行：正式启动时，打洞之前要过的就是这一关。
fn site_line(reached: Result<(), String>) -> String {
    match reached {
        Ok(()) => "e-hentai.org can be reached from here. --nat-punch needs that: the client checks it before it punches the hole.\n".to_owned(),
        Err(failure) => {
            format!("With --nat-punch the client would stop before it punches the hole: {failure}\n")
        }
    }
}

/// 请路由器把它 WAN 口上的 port 转给本机的同一个端口：TCP 的，http3 的话还有 UDP 的。返回的
/// 第二项说 TCP 的那一个这一回做成了没有。
pub(super) async fn forward(options: &Options, port: u16, http3: bool) -> (Vec<Forward>, bool) {
    let udp = async {
        match http3 {
            true => Some(forward_port(options.forward(Protocol::Udp, port)).await.0),
            false => None,
        }
    };
    let tcp = forward_port(options.forward(Protocol::Tcp, port));
    let ((tcp, forwarded), udp) = tokio::join!(tcp, udp);
    (iter::once(tcp).chain(udp).collect(), forwarded)
}

/// 请路由器转发一个端口；返回的第二项说这一回做成了没有。做不成只告警，不拦着启动：端口也
/// 可能是用户自己在路由器上转好的。后台隔一阵再试。
async fn forward_port(config: ForwardConfig) -> (Forward, bool) {
    let ForwardConfig { protocol, port, .. } = config;
    info!("Asking the router to forward {protocol} port {port} to this machine...");
    let (forward, outcome) = Forward::open(config).await;
    if let Err(error) = &outcome {
        warn!(
            "Could not have the router forward {protocol} port {port} ({error}); will keep trying. Check that NAT-PMP or UPnP is turned on in the router; with Docker, the container has to use the host network."
        );
    }
    (forward, outcome.is_ok())
}

/// 执行用户给的程序，参数是公网 IP 和端口。它失败了只告警：端口对不上的话，后面还会拦住。
async fn run(command: &Path, public: SocketAddrV4) {
    let command_line = format!("{} {} {}", command.display(), public.ip(), public.port());
    info!("Running {command_line}");
    let mut program = Command::new(command);
    program
        .arg(public.ip().to_string())
        .arg(public.port().to_string())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    descriptors::restore_for(&mut program);
    let status = program.status().await;
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => warn!("{command_line} failed: {status}"),
        Err(error) => warn!("Could not run {}: {error}", command.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_says_whether_the_site_stands_in_the_way_of_punching() {
        let line = site_line(Ok(()));
        assert!(line.starts_with("e-hentai.org can be reached from here."), "{line}");
        assert!(line.ends_with('\n'), "{line}");

        let line = site_line(Err("Could not reach e-hentai.org: no route.".to_owned()));
        assert!(line.starts_with("With --nat-punch the client would stop"), "{line}");
        assert!(line.ends_with("Could not reach e-hentai.org: no route.\n"), "{line}");
    }
}
