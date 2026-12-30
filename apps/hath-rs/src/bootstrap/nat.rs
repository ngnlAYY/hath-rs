//! NAT traversal bootstrap: hole punching, site registration, port forwarding, and --nat-probe.

use std::iter;
use std::net::SocketAddrV4;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use crate::fetch::Fetcher;
use crate::nat::{Forward, ForwardConfig, Hole, HoleConfig, Protocol, survey};
use crate::rpc::RpcClient;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio::process::Command;
use tracing::{info, warn};

use super::cli::Options;
use super::descriptors;
use super::handshake::log_in;
use super::signals::continue_requested;
use super::site::Site;
use super::{Fallible, notice};
use crate::logging;

pub(super) struct Mapping {
    hole: Hole,
    public: SocketAddrV4,
}

impl Mapping {
    pub(super) async fn open(
        config: HoleConfig,
        notify: Option<&Path>,
        site: &Site,
    ) -> Fallible<(TcpListener, Self)> {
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

    pub(super) async fn settle(&self, rpc: &RpcClient, settings: &RwLock<Settings>) -> Fallible {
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
            settings.write().port = 0;
            if !log_in(rpc).await? {
                return Err("The server no longer accepts this Client ID and Key.".into());
            }
        }
    }

    pub(super) fn check(&self) -> Fallible {
        let current = self.hole.public_addr();
        if current == self.public { Ok(()) } else { Err(self.changed_to(current).into()) }
    }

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

pub(super) async fn probe(options: &Options) -> Fallible {
    info!("Looking at the network. This takes a few seconds, and changes nothing on the router...");
    let fetcher = Fetcher::new(options.image_proxy().as_deref(), options.local())?;
    let site = Site::anonymous(Arc::new(fetcher));
    let (forward, hole) = (options.forward(Protocol::Tcp, 0), options.hole());
    let reached = async { site.reach().await.map_err(|error| error.to_string()) };
    let (network, reached) = tokio::join!(survey(&forward, &hole), reached);
    logging::flush();
    print!("{network}{}", site_line(reached));
    Ok(())
}

fn site_line(reached: Result<(), String>) -> String {
    match reached {
        Ok(()) => "e-hentai.org can be reached from here. --nat-punch needs that: the client checks it before it punches the hole.\n".to_owned(),
        Err(failure) => {
            format!("With --nat-punch the client would stop before it punches the hole: {failure}\n")
        }
    }
}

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

async fn run(command: &Path, public: SocketAddrV4) {
    let command_line = format!("{} {} {}", command.display(), public.ip(), public.port());
    info!("Running {command_line}");
    let mut program = Command::new(command);
    program.args([public.ip().to_string(), public.port().to_string()]);
    program.stdin(Stdio::null()).kill_on_drop(true);
    descriptors::restore_for(&mut program);
    match program.status().await {
        Ok(status) if status.success() => {}
        Ok(status) => warn!("{command_line} failed: {status}"),
        Err(error) => warn!("Could not run {}: {error}", command.display()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::Duration;

    use crate::bootstrap::signals::testing::{TURN, keep_sending};
    use crate::bootstrap::site::tests::anonymous_at;
    use crate::rpc::mock::{STARTING, closed_addr, http_reply, rpc_client, serve_http, signed_ok};
    use rustix::process::Signal;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

    /// 走 TCP 的假 STUN 服务器：报出连进来的地址，端口加上 `skew`。
    async fn stun_server(skew: Arc<AtomicU16>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, SocketAddr::V4(peer))) = listener.accept().await {
                let mut request = [0; 20];
                if stream.read_exact(&mut request).await.is_err() {
                    continue;
                }
                let port = (peer.port() + skew.load(Ordering::Relaxed)).to_be_bytes();
                let mut response = vec![0x01, 0x01, 0x00, 0x0C];
                response.extend_from_slice(&request[4..]);
                response.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                response.extend([port[0] ^ MAGIC[0], port[1] ^ MAGIC[1]]);
                response.extend(peer.ip().octets().iter().zip(MAGIC).map(|(b, m)| b ^ m));
                let _ = stream.write_all(&response).await;
            }
        });
        address
    }

    async fn reachable_site() -> Site {
        anonymous_at(serve_http(|_, _| http_reply(200, "ok")).await.0)
    }

    async fn rpc_answering(body: Vec<u8>) -> (RpcClient, Arc<RwLock<Settings>>) {
        let (address, _) = serve_http(move |_, _| http_reply(200, body.clone())).await;
        rpc_client(address)
    }

    #[tokio::test]
    async fn the_mapping_waits_for_the_settings_page_and_is_lost_when_the_nat_moves_it() {
        let _turn = TURN.lock().await;
        let skew = Arc::new(AtomicU16::new(0));
        let stun = vec![stun_server(skew.clone()).await, stun_server(skew.clone()).await];
        let (keepalive, _) = serve_http(|_, _| http_reply(200, "")).await;
        let config = HoleConfig {
            local_address: Ipv4Addr::LOCALHOST,
            stun_servers: stun,
            keepalive_host: keepalive.to_string(),
            // 复查公网地址要在下一拍之前做完：留够在模拟器里跑两趟 STUN 的时间
            keepalive_interval: Duration::from_millis(200),
            ..HoleConfig::default()
        };
        let missing = Path::new("/no/such/notify-command");
        let (_listener, mapping) =
            Mapping::open(config, Some(missing), &reachable_site().await).await.unwrap();
        mapping.check().unwrap();
        let public = mapping.public.port();

        // 设置页上的端口已经对了：不用等；服务器看到的地址不同只提醒
        let (rpc, settings) = rpc_answering(signed_ok(&[&format!("port={public}")])).await;
        settings.write().port = public;
        settings.write().host = "198.51.100.9".to_owned();
        mapping.settle(&rpc, &settings).await.unwrap();
        // 不对：等 SIGUSR1，再登录一回看改过来没有
        settings.write().port = public.wrapping_add(1);
        keep_sending(Signal::USR1, mapping.settle(&rpc, &settings)).await.unwrap();
        let (refusing, settings) = rpc_answering(b"FAIL_CLIENT_KEY_INVALID".to_vec()).await;
        settings.write().port = public.wrapping_add(1);
        let error = keep_sending(Signal::USR1, mapping.settle(&refusing, &settings)).await;
        assert!(error.unwrap_err().to_string().contains("no longer accepts"));

        // NAT 换了映射：不再等下去
        skew.store(1, Ordering::Relaxed);
        assert!(mapping.lost().await.contains("The NAT mapping changed from"));
        assert!(mapping.check().is_err());
        let (rpc, settings) = rpc_answering(signed_ok(&[])).await;
        settings.write().port = public.wrapping_add(1);
        let error = mapping.settle(&rpc, &settings).await.unwrap_err().to_string();
        assert!(error.contains("The NAT mapping changed from"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn no_hole_is_punched_when_the_site_or_the_nat_cannot_be_reached() {
        let unreachable = anonymous_at(closed_addr());
        let error = Mapping::open(HoleConfig::default(), None, &unreachable).await.err().unwrap();
        assert!(error.to_string().starts_with("Could not reach e-hentai.org"), "{error}");
        let config = HoleConfig {
            local_address: Ipv4Addr::LOCALHOST,
            keepalive_host: closed_addr().to_string(),
            ..HoleConfig::default()
        };
        let error = Mapping::open(config, None, &reachable_site().await).await.err().unwrap();
        assert!(error.to_string().starts_with("Could not punch a hole"), "{error}");
        assert!(site_line(Ok(())).starts_with("e-hentai.org can be reached"));
        assert!(site_line(Err("no route".to_owned())).ends_with("the hole: no route\n"));
        // --nat-probe 只看不动：代理、STUN 服务器和 DNS 服务器都连不上，照样给出报告
        let a = closed_addr();
        let line =
            format!("--host=127.0.0.1 --dns={a} --proxy=socks5://{a} --nat-stun-servers={a},{a}");
        let (options, _) = super::super::cli::parse(line.split(' ').map(str::to_owned)).unwrap();
        probe(&options).await.unwrap();
    }

    #[tokio::test]
    async fn the_notify_command_is_run_with_the_public_address() {
        let _starting = STARTING.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let (script, said) = (dir.path().join("notify"), dir.path().join("said"));
        let public = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4443);
        for code in [0, 1] {
            let text = format!("#!/bin/sh\necho \"$1:$2\" > {}\nexit {code}\n", said.display());
            fs::write(&script, text).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            run(&script, public).await;
            assert_eq!(fs::read_to_string(&said).unwrap(), "198.51.100.1:4443\n");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn forwards_keep_trying_when_there_is_no_router() {
        let mut options = Options::default();
        options.host = Some(Ipv4Addr::LOCALHOST);
        for (http3, count) in [(true, 2), (false, 1)] {
            let (forwards, forwarded) = forward(&options, 4443, http3).await;
            assert_eq!((forwards.len(), forwarded), (count, false));
            for mut forward in forwards {
                forward.close().await;
            }
        }
    }
}
