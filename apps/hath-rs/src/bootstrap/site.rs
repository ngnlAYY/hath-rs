//! Site reachability check and settings-page port registration during --nat-punch bootstrap.

use std::env;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use crate::fetch::Fetcher;
use crate::rpc::RpcClient;
use crate::site::{Account, SITE, SettingsPage, SiteError};
use tracing::{info, warn};

use super::Fallible;

const MEMBER_VAR: &str = "HATH_IPB_MEMBER_ID";
const HASH_VAR: &str = "HATH_IPB_PASS_HASH";
const ROUNDS: u32 = 4;
const PAUSE: Duration = Duration::from_secs(15);

pub(super) enum Site {
    Anonymous { fetcher: Arc<Fetcher>, site: String },
    Signed { page: SettingsPage, rpc: Arc<RpcClient> },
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
            Some(account) => Self::Signed {
                page: SettingsPage::new(fetcher.clone(), SITE, account, client_id),
                rpc: rpc.clone(),
            },
            None => Self::anonymous(fetcher.clone()),
        })
    }

    pub(super) fn anonymous(fetcher: Arc<Fetcher>) -> Self {
        Self::Anonymous { fetcher, site: SITE.to_owned() }
    }

    pub(super) async fn reach(&self) -> Fallible {
        match self {
            Self::Anonymous { fetcher, site } => {
                info!("Checking that e-hentai.org can be reached...");
                crate::site::reach(fetcher, site).await.map_err(|error| {
                    format!(
                        "Could not reach e-hentai.org: {error}. The port that the NAT picks has to be set on the H@H settings page there, so no hole is punched; check that the site can be reached from here, or name a proxy that reaches it with --proxy."
                    )
                })?;
            }
            Self::Signed { page, .. } => {
                info!("Reading the H@H settings page of this client at e-hentai.org...");
                let form = page.read().await.map_err(|error| {
                    format!(
                        "Could not read the H@H settings page at e-hentai.org: {error}. Without it the port that the NAT picks cannot be registered; check that the site can be reached from here, and {MEMBER_VAR} and {HASH_VAR}."
                    )
                })?;
                info!("The settings page has port {} for this client.", form.port());
            }
        }
        Ok(())
    }

    pub(super) async fn register(&self, port: u16) -> Fallible {
        let Self::Signed { page, rpc } = self else {
            return Ok(());
        };
        let mut told_server = false;
        let mut failure = String::new();
        for round in 0..ROUNDS {
            if round > 0 {
                warn!(
                    "Could not set the port on the H@H settings page ({failure}); trying again in {} seconds.",
                    PAUSE.as_secs()
                );
                tokio::time::sleep(PAUSE).await;
            }
            match attempt(page, rpc, port, &mut told_server).await {
                Ok(()) => return Ok(()),
                Err(reason) => failure = reason,
            }
        }
        Err(format!("Could not set the port to {port} on the H@H settings page: {failure}.").into())
    }
}

async fn attempt(
    page: &SettingsPage,
    rpc: &RpcClient,
    port: u16,
    told_server: &mut bool,
) -> Result<(), String> {
    let form = page.read().await.map_err(|error| error.to_string())?;
    if form.port() == port {
        info!("The H@H settings page has port {port} for this client, as the NAT does.");
        return Ok(());
    }
    if form.locked() {
        if !mem::replace(told_server, true) {
            info!(
                "The port is locked on the settings page, as the server has the client as running; telling the server that it is not..."
            );
            if let Err(error) = rpc.stop().await {
                warn!("Could not tell the server that the client is not running: {error}");
            }
        }
        return Err(SiteError::Locked.to_string());
    }
    info!("Setting the port on the H@H settings page from {} to {port}...", form.port());
    let sent = page.submit(&form, port).await;
    let now = page.read().await.map_err(|error| error.to_string())?.port();
    match sent {
        _ if now == port => {
            info!("The H@H settings page now has port {port} for this client.");
            Ok(())
        }
        Ok(()) => Err(format!("the site took the form, but the page still has port {now}")),
        Err(error) => Err(error.to_string()),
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
pub(super) mod tests {
    use std::net::SocketAddr;

    use crate::fetch::Local;
    use crate::rpc::mock::{ID, closed_addr, http_reply, rpc_client, serve_http, signed_ok};
    use parking_lot::Mutex;

    use super::*;

    const GET: &str = "GET /hentaiathome.php?cid=12345&act=settings HTTP/1.1";
    const POST: &str = "POST /hentaiathome.php?cid=12345&act=settings HTTP/1.1";

    pub(in crate::bootstrap) fn anonymous_at(address: SocketAddr) -> Site {
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        Site::Anonymous { fetcher, site: format!("http://{address}") }
    }

    /// 假的设置页和 RPC 服务器所在的世界。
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
            return http_reply(302, "");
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

    async fn site_in(world: World) -> (Site, Arc<Mutex<World>>) {
        let world = Arc::new(Mutex::new(world));
        let (on_site, on_rpc) = (world.clone(), world.clone());
        let (site, _) =
            serve_http(move |request, _| site_answer(&mut on_site.lock(), request)).await;
        let (rpc, _) = serve_http(move |request, _| {
            let mut world = on_rpc.lock();
            world.rpc_requests.push(request.lines().next().unwrap().to_owned());
            if request.contains("act=client_stop&") && world.unlocks_on_stop {
                world.locked = false;
            }
            http_reply(200, signed_ok(&[]))
        })
        .await;
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let account = Account::new("7654321", "0123456789abcdef").unwrap();
        let page = SettingsPage::new(fetcher, &format!("http://{site}"), account, ID);
        (Site::Signed { page, rpc: Arc::new(rpc_client(rpc).0) }, world)
    }

    #[tokio::test(start_paused = true)]
    async fn the_port_is_set_on_the_settings_page_and_tried_again_while_it_is_locked() {
        let world = |port, locked, unlocks_on_stop, ignores_forms| World {
            port,
            locked,
            unlocks_on_stop,
            ignores_forms,
            ..World::default()
        };
        for (world, site_requests, told_server, failure) in [
            (world(50001, false, false, false), vec![GET], 0, ""),
            (world(4443, false, false, false), vec![GET, POST, GET], 0, ""),
            (world(4443, true, true, false), vec![GET, GET, POST, GET], 1, ""),
            (world(4443, true, false, false), vec![GET; 4], 1, "the port is locked"),
            (world(4443, false, false, true), [GET, POST, GET].repeat(4), 0, "has port 4443"),
            (World { signed_out: true, ..World::default() }, vec![GET; 4], 0, "the cookies"),
        ] {
            let (site, world) = site_in(world).await;
            let failed = site.register(50001).await.err().map(|error| error.to_string());
            let world = world.lock();
            assert_eq!(world.site_requests, site_requests);
            assert_eq!(world.rpc_requests.len(), told_server);
            assert!(world.rpc_requests.iter().all(|request| request.contains("act=client_stop&")));
            match failed {
                None => assert_eq!((failure, world.port), ("", 50001)),
                Some(error) => assert!(
                    error.starts_with("Could not set the port to 50001") && error.contains(failure),
                    "{error}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn the_site_has_to_be_reached_before_the_hole_is_punched() {
        let (site, _) = site_in(World::default()).await;
        site.reach().await.unwrap();
        let (site, world) = site_in(World { signed_out: true, ..World::default() }).await;
        let error = site.reach().await.unwrap_err().to_string();
        assert!(error.starts_with("Could not read the H@H settings page"), "{error}");
        assert!(error.contains("does not accept the cookies") && error.contains("HATH_IPB_MEMBER"));
        assert_eq!(world.lock().site_requests, [GET]);
        assert!(world.lock().rpc_requests.is_empty());
        // 没有账号：随便一页答了就行，端口不用改
        let (address, requests) = serve_http(|_, _| http_reply(302, "")).await;
        anonymous_at(address).reach().await.unwrap();
        anonymous_at(address).register(50001).await.unwrap();
        assert_eq!(requests.lock().len(), 1);
        assert!(requests.lock()[0].starts_with("GET /hentaiathome.php HTTP/1.1\r\n"));
        let error = anonymous_at(closed_addr()).reach().await.unwrap_err().to_string();
        assert!(error.starts_with("Could not reach e-hentai.org") && error.contains("--proxy"));

        // 账号的 cookie 不照抄进报错
        let var = |v: &str| Some(v.to_owned());
        assert!(account(None, None, true).unwrap().is_none());
        assert!(account(None, None, false).unwrap().is_none());
        assert!(account(var(" 7654321 "), var("0123456789abcdef\n"), true).unwrap().is_some());
        for (member, hash) in [
            (var("7654321"), None),
            (None, var("0123456789abcdef")),
            (var("someone"), var("0123456789abcdef")),
            (var("7654321"), var("0123456789abcdef; other=1")),
            (var("7654321"), var("")),
        ] {
            let error = account(member, hash, true).err().unwrap();
            assert!(error.contains("must both be set") && error.ends_with("refusing to start."));
            assert!(!error.contains("0123456789abcdef"));
        }
        let error = account(var("7654321"), var("0123456789abcdef"), false).err().unwrap();
        assert!(error.contains("they are for --nat-punch") && !error.contains("0123456789abcdef"));
    }
}
