//! 网站在启动流程里的那一段：账号从哪里来；打洞之前先看网站够不够得着，给了账号的话看的是设置
//! 页读不读得到；洞打好之后把设置页上登记的端口改成公网端口。

use std::env;
use std::error::Error;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use hath_fetch::Fetcher;
use hath_rpc::RpcClient;
use hath_site::{Account, SITE, SettingsPage, SiteError};
use tracing::{info, warn};

const MEMBER_VAR: &str = "HATH_IPB_MEMBER_ID";
const HASH_VAR: &str = "HATH_IPB_PASS_HASH";

/// 端口没改成的话，总共试这么多回。
const ROUNDS: u32 = 4;

/// 两回之间歇这么久。服务器听说客户端停了之后，网站要过一阵才把端口那一栏解开。
const PAUSE: Duration = Duration::from_secs(15);

/// 打洞时网站的两种用法。
pub(super) enum Site {
    /// 没有给网站的账号：端口由人或者用户的脚本去登记，这里只看网站够不够得着。
    Anonymous { fetcher: Arc<Fetcher>, site: String },
    /// 给了账号：客户端自己登记。
    Signed(Registrar),
}

impl Site {
    /// 环境变量里给了网站的账号，就是要客户端自己去改设置页。两个变量只设置了一个、值不合规，
    /// 或者没有要求打洞（给了也用不上），是错误。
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

    /// 没有账号时的网站：只看它够不够得着。
    pub(super) fn anonymous(fetcher: Arc<Fetcher>) -> Self {
        Self::Anonymous { fetcher, site: SITE.to_owned() }
    }

    /// 打洞之前先看一眼：网站够不着的话，NAT 挑的端口登记不上，洞打了、登录了也是白费，不如
    /// 现在就停下。
    pub(super) async fn reach(&self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Anonymous { fetcher, site } => {
                info!("Checking that e-hentai.org can be reached...");
                hath_site::reach(fetcher, site).await.map_err(|error| {
                    format!(
                        "Could not reach e-hentai.org: {error}. The port that the NAT picks has to be set on the H@H settings page there, so no hole is punched; check that the site can be reached from here, or name a proxy that reaches it with --proxy."
                    )
                })?;
                Ok(())
            }
            Self::Signed(registrar) => registrar.reach().await,
        }
    }

    /// 洞打好之后：给了账号的话，把设置页上登记的端口改成 port；没给的话，那是人或者用户的
    /// 脚本的事。
    pub(super) async fn register(&self, port: u16) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Anonymous { .. } => Ok(()),
            Self::Signed(registrar) => registrar.register(port).await,
        }
    }
}

/// 替用户改设置页上的端口用得着的东西。
pub(super) struct Registrar {
    page: SettingsPage,
    /// 端口那一栏锁着的时候，靠它告诉服务器客户端没在跑。
    rpc: Arc<RpcClient>,
    pause: Duration,
}

impl Registrar {
    /// 设置页读不读得到。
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

    /// 把设置页上登记的端口改成 port；已经是它的话，什么都不动。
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

    /// 试一回：读，对不上就改，再读一遍看改成了没有。
    async fn attempt(&self, port: u16, told_server: &mut bool) -> Result<(), String> {
        let form = self.page.read().await.map_err(|error| error.to_string())?;
        if form.port() == port {
            info!("The H@H settings page has port {port} for this client, as the NAT does.");
            return Ok(());
        }
        if form.locked() {
            // 上一回没有好好退出的话，服务器还当这个客户端在线。眼下它确实没在跑：照实告诉
            // 服务器，网站才肯让改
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
        // 网站收下了不等于改成了，说没收下也不等于没改成：以再读到的为准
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

/// 环境变量里的网站账号，见 [`Site::from_env`]。说缘故时不照抄变量的值：那是账号的凭据。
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

    use hath_fetch::Local;
    use hath_protocol::settings::Settings;
    use hath_protocol::sign::{Credentials, sha1_hex};
    use parking_lot::{Mutex, RwLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    /// 本机上假的网站和假的 RPC 服务器眼下的样子，和它们各自收到过的请求（只记头一行）。
    #[derive(Default)]
    struct World {
        /// 设置页上登记的端口。
        port: u16,
        /// 端口那一栏锁着。
        locked: bool,
        /// 服务器听说客户端停了，网站就把端口那一栏解开。
        unlocks_on_stop: bool,
        /// 提交上来的表单，网站收下了却不作数。
        ignores_forms: bool,
        /// 网站不认 cookie：让去登录。
        signed_out: bool,
        site_requests: Vec<String>,
        rpc_requests: Vec<String>,
    }

    fn first_line(request: &str) -> String {
        request.lines().next().unwrap().to_owned()
    }

    fn ok(body: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    /// 假网站对一个请求的答复。
    fn site_answer(world: &mut World, request: &str) -> String {
        world.site_requests.push(first_line(request));
        if world.signed_out {
            return "HTTP/1.1 302 Found\r\nLocation: /bounce_login.php\r\nContent-Length: 0\r\n\r\n"
                .to_owned();
        }
        if request.starts_with("POST ")
            && !world.ignores_forms
            && let Some((_, port)) = request.split_once("f_port=")
        {
            world.port = port.split('&').next().unwrap().parse().unwrap();
        }
        let disabled = if world.locked { " disabled=\"disabled\"" } else { "" };
        ok(&format!(
            r#"<form method="post"><input type="hidden" name="settings" value="1" />
<input type="text" name="f_port" value="{}"{disabled} /></form>"#,
            world.port
        ))
    }

    /// 假的 RPC 服务器对一个请求的答复：什么都答应。
    fn rpc_answer(world: &mut World, request: &str) -> String {
        world.rpc_requests.push(first_line(request));
        if request.contains("act=client_stop") && world.unlocks_on_stop {
            world.locked = false;
        }
        ok(&format!("OK-1-{}", sha1_hex(&format!("1-{KEY}"))))
    }

    /// 起一台假服务器：每个请求连正文读完，交给 answer。
    async fn serve(world: Arc<Mutex<World>>, answer: fn(&mut World, &str) -> String) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                }
                let mut request = String::from_utf8(request).unwrap();
                let length = request
                    .split("\r\nContent-Length: ")
                    .nth(1)
                    .map_or(0, |rest| rest.split("\r\n").next().unwrap().parse().unwrap());
                let mut body = vec![0; length];
                socket.read_exact(&mut body).await.unwrap();
                request.push_str(&String::from_utf8(body).unwrap());
                let response = answer(&mut world.lock(), &request);
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        address
    }

    /// 客户端 12345 的设置页，在一台样子是 world 的假网站上；RPC 服务器也是假的。
    async fn site_in(world: World) -> (Site, Arc<Mutex<World>>) {
        let world = Arc::new(Mutex::new(world));
        let site = serve(world.clone(), site_answer).await;
        let rpc = serve(world.clone(), rpc_answer).await;
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", &rpc.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &rpc.port().to_string()).unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let credentials = Credentials::new(12345, KEY).unwrap();
        let rpc = RpcClient::new(credentials, Arc::new(RwLock::new(settings)), fetcher.clone());
        let account = Account::new("7654321", "0123456789abcdef").unwrap();
        let page = SettingsPage::new(fetcher, &format!("http://{site}"), account, 12345);
        let registrar = Registrar { page, rpc: Arc::new(rpc), pause: Duration::from_millis(10) };
        (Site::Signed(registrar), world)
    }

    /// 没有给账号的时候，address 那台网站。
    fn anonymous_at(address: SocketAddr) -> Site {
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        Site::Anonymous { fetcher, site: format!("http://{address}") }
    }

    const GET: &str = "GET /hentaiathome.php?cid=12345&act=settings HTTP/1.1";
    const POST: &str = "POST /hentaiathome.php?cid=12345&act=settings HTTP/1.1";

    #[tokio::test]
    async fn a_port_that_is_already_the_one_is_left_alone() {
        let (site, world) = site_in(World { port: 50001, ..World::default() }).await;

        site.register(50001).await.unwrap();

        let world = world.lock();
        assert_eq!(world.site_requests, [GET]);
        assert!(world.rpc_requests.is_empty());
    }

    #[tokio::test]
    async fn the_port_is_set_and_then_read_back() {
        let (site, world) = site_in(World { port: 4443, ..World::default() }).await;

        site.register(50001).await.unwrap();

        let world = world.lock();
        assert_eq!(world.port, 50001);
        assert_eq!(world.site_requests, [GET, POST, GET]);
        assert!(world.rpc_requests.is_empty());
    }

    #[tokio::test]
    async fn a_locked_port_is_set_once_the_server_knows_the_client_is_not_running() {
        let world = World { port: 4443, locked: true, unlocks_on_stop: true, ..World::default() };
        let (site, world) = site_in(world).await;

        site.register(50001).await.unwrap();

        let world = world.lock();
        assert_eq!(world.port, 50001);
        assert_eq!(world.site_requests, [GET, GET, POST, GET]);
        assert_eq!(world.rpc_requests.len(), 1);
        assert!(world.rpc_requests[0].contains("act=client_stop&"), "{}", world.rpc_requests[0]);
    }

    #[tokio::test]
    async fn a_port_that_stays_locked_is_given_up_on() {
        let (site, world) = site_in(World { port: 4443, locked: true, ..World::default() }).await;

        let error = site.register(50001).await.unwrap_err().to_string();

        assert!(error.starts_with("Could not set the port to 50001"), "{error}");
        assert!(error.contains("the port is locked"), "{error}");
        let world = world.lock();
        assert_eq!(world.port, 4443);
        assert_eq!(world.site_requests, [GET; 4]);
        // 服务器只用告诉一回
        assert_eq!(world.rpc_requests.len(), 1);
    }

    #[tokio::test]
    async fn a_page_that_does_not_take_the_port_is_given_up_on() {
        let world = World { port: 4443, ignores_forms: true, ..World::default() };
        let (site, world) = site_in(world).await;

        let error = site.register(50001).await.unwrap_err().to_string();

        assert!(error.contains("the page still has port 4443"), "{error}");
        assert_eq!(world.lock().site_requests.len(), 12);
    }

    #[tokio::test]
    async fn the_page_has_to_be_readable_before_the_hole_is_punched() {
        let (site, _) = site_in(World { port: 4443, ..World::default() }).await;
        site.reach().await.unwrap();

        let (site, world) = site_in(World { signed_out: true, ..World::default() }).await;
        let error = site.reach().await.unwrap_err().to_string();
        assert!(error.starts_with("Could not read the H@H settings page"), "{error}");
        assert!(error.contains("does not accept the cookies"), "{error}");
        assert!(error.contains("HATH_IPB_MEMBER_ID"), "{error}");
        // 只看，不改，也不去惊动服务器
        let world = world.lock();
        assert_eq!(world.site_requests, [GET]);
        assert!(world.rpc_requests.is_empty());
    }

    #[tokio::test]
    async fn without_an_account_the_site_only_has_to_answer() {
        // 没有登录的，网站让去登录页：那也是答了
        let world = Arc::new(Mutex::new(World { signed_out: true, ..World::default() }));
        let site = anonymous_at(serve(world.clone(), site_answer).await);

        site.reach().await.unwrap();
        // 端口由人或者用户的脚本去登记：这里什么都不发
        site.register(50001).await.unwrap();

        assert_eq!(world.lock().site_requests, ["GET /hentaiathome.php HTTP/1.1"]);
    }

    #[tokio::test]
    async fn without_an_account_a_site_that_cannot_be_reached_stops_the_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let error = anonymous_at(address).reach().await.unwrap_err().to_string();

        assert!(error.starts_with("Could not reach e-hentai.org"), "{error}");
        assert!(error.contains("--proxy"), "{error}");
    }

    #[test]
    fn the_account_comes_from_the_environment_whole_or_not_at_all() {
        let var = |value: &str| Some(value.to_owned());
        assert!(account(None, None, true).unwrap().is_none());
        assert!(account(None, None, false).unwrap().is_none());
        assert!(account(var(" 7654321 "), var("0123456789abcdef\n"), true).unwrap().is_some());

        for (member_id, pass_hash) in [
            (var("7654321"), None),
            (None, var("0123456789abcdef")),
            (var("someone"), var("0123456789abcdef")),
            (var("7654321"), var("0123456789abcdef; other=1")),
            (var("7654321"), var("")),
        ] {
            let Err(reason) = account(member_id, pass_hash, true) else {
                panic!("an account that cannot be used was taken");
            };
            assert!(reason.contains("must both be set"), "{reason}");
            assert!(reason.ends_with("refusing to start."), "{reason}");
            assert!(!reason.contains("0123456789abcdef"), "{reason}");
        }
    }

    #[test]
    fn an_account_that_would_go_unused_keeps_the_client_from_starting() {
        let var = |value: &str| Some(value.to_owned());
        let Err(reason) = account(var("7654321"), var("0123456789abcdef"), false) else {
            panic!("an account was taken without --nat-punch");
        };
        assert!(reason.contains("they are for --nat-punch"), "{reason}");
        assert!(reason.ends_with("refusing to start."), "{reason}");
        assert!(!reason.contains("0123456789abcdef"), "{reason}");
    }
}
