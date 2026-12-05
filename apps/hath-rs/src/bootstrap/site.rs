//! Site reachability check and settings-page port registration during --nat-punch bootstrap.

use std::env;
use std::error::Error;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use crate::fetch::Fetcher;
use crate::rpc::RpcClient;
use crate::site::{Account, SITE, SettingsPage, SiteError};
use tracing::{info, warn};

const MEMBER_VAR: &str = "HATH_IPB_MEMBER_ID";
const HASH_VAR: &str = "HATH_IPB_PASS_HASH";
const ROUNDS: u32 = 4;
const PAUSE: Duration = Duration::from_secs(15);

pub(super) enum Site {
    Anonymous { fetcher: Arc<Fetcher>, site: String },
    Signed(Registrar),
}

impl Site {
    pub(super) fn from_env(
        punching: bool,
        fetcher: &Arc<Fetcher>,
        rpc: &Arc<RpcClient>,
        client_id: u32,
    ) -> Result<Self, String> {
        let account = account(env::var(MEMBER_VAR).ok(), env::var(HASH_VAR).ok(), punching)?;
        Ok(match account {
            Some(account) => Self::Signed(Registrar {
                page: SettingsPage::new(fetcher.clone(), SITE, account, client_id),
                rpc: rpc.clone(),
                pause: PAUSE,
            }),
            None => Self::anonymous(fetcher.clone()),
        })
    }

    pub(super) fn anonymous(fetcher: Arc<Fetcher>) -> Self {
        Self::Anonymous { fetcher, site: SITE.to_owned() }
    }

    pub(super) async fn reach(&self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Anonymous { fetcher, site } => {
                info!("Checking that e-hentai.org can be reached...");
                crate::site::reach(fetcher, site).await.map_err(|error| {
                    format!(
                        "Could not reach e-hentai.org: {error}. The port that the NAT picks has to be set on the H@H settings page there, so no hole is punched; check that the site can be reached from here, or name a proxy that reaches it with --proxy."
                    )
                })?;
                Ok(())
            }
            Self::Signed(registrar) => registrar.reach().await,
        }
    }

    pub(super) async fn register(&self, port: u16) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Anonymous { .. } => Ok(()),
            Self::Signed(registrar) => registrar.register(port).await,
        }
    }
}

pub(super) struct Registrar {
    page: SettingsPage,
    rpc: Arc<RpcClient>,
    pause: Duration,
}

impl Registrar {
    async fn reach(&self) -> Result<(), Box<dyn Error>> {
        info!("Reading the H@H settings page of this client at e-hentai.org...");
        let form = self.page.read().await.map_err(|error| {
            format!(
                "Could not read the H@H settings page at e-hentai.org: {error}. Without it the port that the NAT picks cannot be registered; check that the site can be reached from here, and {MEMBER_VAR} and {HASH_VAR}."
            )
        })?;
        info!("The settings page has port {} for this client.", form.port());
        Ok(())
    }

    async fn register(&self, port: u16) -> Result<(), Box<dyn Error>> {
        let mut told_server = false;
        let mut failure = String::new();
        for round in 0..ROUNDS {
            if round > 0 {
                warn!(
                    "Could not set the port on the H@H settings page ({failure}); trying again in {} seconds.",
                    self.pause.as_secs()
                );
                tokio::time::sleep(self.pause).await;
            }
            match self.attempt(port, &mut told_server).await {
                Ok(()) => return Ok(()),
                Err(reason) => failure = reason,
            }
        }
        Err(format!("Could not set the port to {port} on the H@H settings page: {failure}.").into())
    }

    async fn attempt(&self, port: u16, told_server: &mut bool) -> Result<(), String> {
        let form = self.page.read().await.map_err(|error| error.to_string())?;
        if form.port() == port {
            info!("The H@H settings page has port {port} for this client, as the NAT does.");
            return Ok(());
        }
        if form.locked() {
            if !mem::replace(told_server, true) {
                info!(
                    "The port is locked on the settings page, as the server has the client as running; telling the server that it is not..."
                );
                if let Err(error) = self.rpc.stop().await {
                    warn!("Could not tell the server that the client is not running: {error}");
                }
            }
            return Err(SiteError::Locked.to_string());
        }
        info!("Setting the port on the H@H settings page from {} to {port}...", form.port());
        let sent = self.page.submit(&form, port).await;
        let now = self.page.read().await.map_err(|error| error.to_string())?.port();
        match sent {
            _ if now == port => {
                info!("The H@H settings page now has port {port} for this client.");
                Ok(())
            }
            Ok(()) => Err(format!("the site took the form, but the page still has port {now}")),
            Err(error) => Err(error.to_string()),
        }
    }
}

fn account(
    member_id: Option<String>,
    pass_hash: Option<String>,
    punching: bool,
) -> Result<Option<Account>, String> {
    if member_id.is_none() && pass_hash.is_none() {
        return Ok(None);
    }
    let account = member_id
        .zip(pass_hash)
        .and_then(|(member_id, pass_hash)| Account::new(member_id.trim(), pass_hash.trim()));
    let Some(account) = account else {
        return Err(format!(
            "{MEMBER_VAR} and {HASH_VAR} must both be set, to the values of the cookies ipb_member_id (digits) and ipb_pass_hash (letters and digits) of the account at e-hentai.org; refusing to start."
        ));
    };
    if !punching {
        return Err(format!(
            "{MEMBER_VAR} and {HASH_VAR} cannot be used (they are for --nat-punch, which is not given); refusing to start."
        ));
    }
    Ok(Some(account))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use crate::fetch::Local;
    use crate::rpc::mock::{ID, closed_addr, http_reply, rpc_client, serve_http, signed_ok};
    use parking_lot::Mutex;

    use super::*;

    #[derive(Default)]
    struct World {
        port: u16,
        locked: bool,
        unlocks_on_stop: bool,
        ignores_forms: bool,
        signed_out: bool,
        site_requests: Vec<String>,
        rpc_requests: Vec<String>,
    }

    fn site_answer(world: &mut World, request: &str) -> Vec<u8> {
        world.site_requests.push(request.lines().next().unwrap().to_owned());
        if world.signed_out {
            return b"HTTP/1.1 302 Found\r\nLocation: /bounce_login.php\r\nContent-Length: 0\r\n\r\n"
                .to_vec();
        }
        if request.starts_with("POST ")
            && !world.ignores_forms
            && let Some((_, port)) = request.split_once("f_port=")
        {
            world.port = port.split('&').next().unwrap().parse().unwrap();
        }
        let disabled = if world.locked { " disabled=\"disabled\"" } else { "" };
        http_reply(
            200,
            format!(
                r#"<form method="post"><input type="hidden" name="settings" value="1" />
<input type="text" name="f_port" value="{}"{disabled} /></form>"#,
                world.port
            ),
        )
    }

    fn rpc_answer(world: &mut World, request: &str) -> Vec<u8> {
        world.rpc_requests.push(request.lines().next().unwrap().to_owned());
        if request.contains("act=client_stop") && world.unlocks_on_stop {
            world.locked = false;
        }
        http_reply(200, signed_ok(&[]))
    }

    async fn site_in(world: World) -> (Site, Arc<Mutex<World>>) {
        let world = Arc::new(Mutex::new(world));
        let (w1, w2) = (world.clone(), world.clone());
        let (site, _) = serve_http(move |req, _| site_answer(&mut w1.lock(), req)).await;
        let (rpc_addr, _) = serve_http(move |req, _| rpc_answer(&mut w2.lock(), req)).await;
        let (rpc, _) = rpc_client(rpc_addr);
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let account = Account::new("7654321", "0123456789abcdef").unwrap();
        let page = SettingsPage::new(fetcher, &format!("http://{site}"), account, ID);
        let registrar = Registrar { page, rpc: Arc::new(rpc), pause: Duration::from_millis(1) };
        (Site::Signed(registrar), world)
    }

    fn anonymous_at(address: SocketAddr) -> Site {
        Site::Anonymous {
            fetcher: Arc::new(Fetcher::new(None, Local::default()).unwrap()),
            site: format!("http://{address}"),
        }
    }

    const GET: &str = "GET /hentaiathome.php?cid=12345&act=settings HTTP/1.1";
    const POST: &str = "POST /hentaiathome.php?cid=12345&act=settings HTTP/1.1";

    #[tokio::test]
    async fn signed_site_registration_cases() {
        let (site, world) = site_in(World { port: 50001, ..World::default() }).await;
        site.register(50001).await.unwrap();
        assert_eq!(world.lock().site_requests, [GET]);
        assert!(world.lock().rpc_requests.is_empty());

        let (site, world) = site_in(World { port: 4443, ..World::default() }).await;
        site.register(50001).await.unwrap();
        assert_eq!(world.lock().port, 50001);
        assert_eq!(world.lock().site_requests, [GET, POST, GET]);

        let (site, world) =
            site_in(World { port: 4443, locked: true, unlocks_on_stop: true, ..World::default() })
                .await;
        site.register(50001).await.unwrap();
        assert_eq!(world.lock().port, 50001);
        assert_eq!(world.lock().site_requests, [GET, GET, POST, GET]);
        assert!(world.lock().rpc_requests[0].contains("act=client_stop&"));

        let (site, world) = site_in(World { port: 4443, locked: true, ..World::default() }).await;
        let err = site.register(50001).await.unwrap_err().to_string();
        assert!(
            err.starts_with("Could not set the port to 50001")
                && err.contains("the port is locked")
        );
        assert_eq!(world.lock().site_requests, [GET; 4]);
        assert_eq!(world.lock().rpc_requests.len(), 1);

        let (site, world) =
            site_in(World { port: 4443, ignores_forms: true, ..World::default() }).await;
        let err = site.register(50001).await.unwrap_err().to_string();
        assert!(err.contains("the page still has port 4443"));
        assert_eq!(world.lock().site_requests.len(), 12);
    }

    #[tokio::test]
    async fn reachability_and_anonymous_and_env_account() {
        let (site, _) = site_in(World { port: 4443, ..World::default() }).await;
        site.reach().await.unwrap();

        let (site, world) = site_in(World { signed_out: true, ..World::default() }).await;
        let err = site.reach().await.unwrap_err().to_string();
        assert!(
            err.starts_with("Could not read the H@H settings page")
                && err.contains("does not accept the cookies")
                && err.contains("HATH_IPB_MEMBER_ID")
        );
        assert_eq!(world.lock().site_requests, [GET]);
        assert!(world.lock().rpc_requests.is_empty());

        let w = Arc::new(Mutex::new(World { signed_out: true, ..World::default() }));
        let w_srv = w.clone();
        let (addr, _) = serve_http(move |req, _| site_answer(&mut w_srv.lock(), req)).await;
        let anon = anonymous_at(addr);
        anon.reach().await.unwrap();
        anon.register(50001).await.unwrap();
        assert_eq!(w.lock().site_requests, ["GET /hentaiathome.php HTTP/1.1"]);

        let err = anonymous_at(closed_addr()).reach().await.unwrap_err().to_string();
        assert!(err.starts_with("Could not reach e-hentai.org") && err.contains("--proxy"));

        let var = |v: &str| Some(v.to_owned());
        assert!(account(None, None, true).unwrap().is_none());
        assert!(account(None, None, false).unwrap().is_none());
        assert!(account(var(" 7654321 "), var("0123456789abcdef\n"), true).unwrap().is_some());
        for (m, h) in [
            (var("7654321"), None),
            (None, var("0123456789abcdef")),
            (var("someone"), var("0123456789abcdef")),
            (var("7654321"), var("0123456789abcdef; other=1")),
            (var("7654321"), var("")),
        ] {
            let err = account(m, h, true).err().unwrap();
            assert!(
                err.contains("must both be set")
                    && err.ends_with("refusing to start.")
                    && !err.contains("0123456789abcdef")
            );
        }
        let err = account(var("7654321"), var("0123456789abcdef"), false).err().unwrap();
        assert!(err.contains("they are for --nat-punch") && !err.contains("0123456789abcdef"));
    }
}
