//! NAT traversal bootstrap: hole punching, site registration, port forwarding, and --nat-probe.

use std::error::Error;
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
#[cfg(unix)]
use super::descriptors;
use super::handshake::log_in;
use super::notice;
use super::signals::continue_requested;
use super::site::Site;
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
            settings.write().port = 0;
            if !log_in(rpc).await? {
                return Err("The server no longer accepts this Client ID and Key.".into());
            }
        }
    }

    pub(super) fn check(&self) -> Result<(), Box<dyn Error>> {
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

pub(super) async fn probe(options: &Options) -> Result<(), Box<dyn Error>> {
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
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::Duration;

    use crate::fetch::Local;
    use crate::rpc::mock::{http_reply, rpc_client, serve_http, signed_ok};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

    async fn stun_server(skew: Arc<AtomicU16>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, peer)) = listener.accept().await else { break };
                let SocketAddr::V4(peer) = peer else { continue };
                let mut req = [0; 20];
                if stream.read_exact(&mut req).await.is_err() {
                    continue;
                }
                let port = (peer.port() + skew.load(Ordering::Relaxed)).to_be_bytes();
                let ip = peer.ip().octets();
                let mut resp = vec![0x01, 0x01, 0x00, 0x0C];
                resp.extend_from_slice(&req[4..]);
                resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                resp.extend([port[0] ^ MAGIC[0], port[1] ^ MAGIC[1]]);
                resp.extend(ip.iter().zip(MAGIC).map(|(b, m)| b ^ m));
                let _ = stream.write_all(&resp).await;
            }
        });
        addr.to_string()
    }

    #[test]
    fn site_line_formats_reachability() {
        let ok = site_line(Ok(()));
        assert!(ok.starts_with("e-hentai.org can be reached") && ok.ends_with('\n'));
        let err = site_line(Err("no route".to_owned()));
        assert!(err.starts_with("With --nat-punch") && err.ends_with("no route\n"));
    }

    #[tokio::test]
    async fn notify_command_handles_success_failure_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4443);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let out = dir.path().join("args.txt");
            let ok_script = dir.path().join("ok.sh");
            std::fs::write(&ok_script, format!("#!/bin/sh\necho \"$1:$2\" > {}\n", out.display()))
                .unwrap();
            std::fs::set_permissions(&ok_script, std::fs::Permissions::from_mode(0o755)).unwrap();
            run(&ok_script, addr).await;
            assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "198.51.100.1:4443");

            let fail_script = dir.path().join("fail.sh");
            std::fs::write(&fail_script, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();
            run(&fail_script, addr).await;
        }

        run(&dir.path().join("no_such_binary"), addr).await;
    }

    #[tokio::test]
    async fn mapping_open_check_settle_and_lost() {
        let skew = Arc::new(AtomicU16::new(0));
        let s1 = stun_server(skew.clone()).await;
        let s2 = stun_server(skew.clone()).await;
        let (ka_addr, _) = serve_http(|_, _| http_reply(200, "")).await;
        let (site_addr, _) = serve_http(|_, _| http_reply(200, "ok")).await;
        let site = Site::Anonymous {
            fetcher: Arc::new(Fetcher::new(None, Local::default()).unwrap()),
            site: format!("http://{site_addr}"),
        };
        let config = HoleConfig {
            local_address: Ipv4Addr::LOCALHOST,
            stun_servers: vec![s1, s2],
            keepalive_host: ka_addr.to_string(),
            keepalive_interval: Duration::from_millis(1),
            ..HoleConfig::default()
        };

        let dir = tempfile::tempdir().unwrap();
        let (_listener, mapping) =
            Mapping::open(config, Some(&dir.path().join("missing_notify")), &site).await.unwrap();
        mapping.check().unwrap();

        let port_str = format!("port={}", mapping.public.port());
        let (rpc_addr, _) = serve_http(move |_, _| http_reply(200, signed_ok(&[&port_str]))).await;
        let (rpc, settings) = rpc_client(rpc_addr);
        settings.write().port = mapping.public.port();
        settings.write().host = "198.51.100.9".to_owned();
        mapping.settle(&rpc, &settings).await.unwrap();

        // Flip STUN skew so mapping moves and `lost()` triggers.
        skew.store(1, Ordering::Relaxed);
        let reason = tokio::time::timeout(Duration::from_secs(5), mapping.lost()).await.unwrap();
        assert!(reason.contains("The NAT mapping changed from"), "{reason}");
    }

    #[tokio::test(start_paused = true)]
    async fn forward_opens_and_closes_when_router_absent() {
        let mut opts = Options::default();
        opts.host = Some(Ipv4Addr::LOCALHOST);
        let (forwards, ok) = forward(&opts, 4443, true).await;
        assert!(!ok);
        assert_eq!(forwards.len(), 2);
        for f in forwards {
            f.close().await;
        }
    }
}
