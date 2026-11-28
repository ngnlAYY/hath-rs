//! 向服务器报到的几步：对时、登录、报告启动完成。对应官方客户端的 ServerHandler。

use std::error::Error;
use std::time::Duration;

use hath_protocol::CLIENT_BUILD;
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::Settings;
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tracing::{info, warn};

use super::notice;

/// 接连几次启动失败的客户端，服务器把它关在门外这么久。
const STARTUP_LOOP_BLOCK: Duration = Duration::from_secs(900);

/// 向服务器同步时钟，并确认它还接受这个版本。
pub(super) async fn contact(
    rpc: &RpcClient,
    settings: &RwLock<Settings>,
) -> Result<(), Box<dyn Error>> {
    info!("Getting initial stats from server...");
    rpc.server_stat()
        .await
        .map_err(|error| format!("Failed to get initial stats from server: {error}"))?;

    let (min_build, cur_build, time_delta) = {
        let settings = settings.read();
        (settings.min_client_build, settings.cur_client_build, settings.server_time_delta)
    };
    if min_build > CLIENT_BUILD {
        return Err(format!(
            "The server requires build {min_build} or newer, but hath-rs is compatible with build {CLIENT_BUILD}."
        )
        .into());
    }
    if cur_build > CLIENT_BUILD {
        warn!(
            "The official client is at build {cur_build}; hath-rs is compatible with build {CLIENT_BUILD}."
        );
    }
    info!("Server contact OK; the server clock is {time_delta} s ahead of the local clock.");
    Ok(())
}

/// 登录，取得服务器下发的设置。false 是服务器不认这份凭据：换一份还可以再试。
pub(super) async fn log_in(rpc: &RpcClient) -> Result<bool, Box<dyn Error>> {
    info!("Reading Hentai@Home client settings from server...");
    let code = match rpc.login().await {
        Ok(()) => {
            info!("Finished applying settings");
            return Ok(true);
        }
        Err(RpcError::Rejected(code)) => code,
        Err(error) => return Err(format!("Failed to log in to the server: {error}").into()),
    };
    if code.starts_with("FAIL_STARTUP_LOOP") {
        notice(&[
            "The server detected that the client is stuck in a startup loop, and has blocked it for 15 minutes.",
            "Fix whatever is preventing the client from starting, and try again in a bit.",
            "The program will terminate when the block is over; hit Ctrl+C to exit right away.",
        ]);
        // 与 hath-rust 一样等到解禁才退：守着本程序的东西（docker、systemd）多半立刻把它再拉
        // 起来，那样每一次都撞在门上
        tokio::time::sleep(STARTUP_LOOP_BLOCK).await;
        return Err(
            "The client has failed too many recent startup attempts; wait 15 minutes and try again."
                .into(),
        );
    }
    if code.starts_with("FAIL_UNSUPPORTED_LOCATION") {
        notice(&[
            "The server detected that the client is located in a country that H@H does not support.",
            &code,
        ]);
        return Err(
            "The client appears to be located in a country that H@H does not support.".into()
        );
    }
    warn!(
        "Authentication failed; the server does not accept this Client ID and Key (Code: {code})"
    );
    Ok(false)
}

/// 告诉服务器启动完成了。它会回连测试，通过后把本客户端登记到网络里。
/// 返回 false 表示测试没有通过，但客户端应当留着不退，方便排查。
pub(super) async fn register(
    rpc: &RpcClient,
    settings: &RwLock<Settings>,
) -> Result<bool, Box<dyn Error>> {
    info!("Notifying the server that we have finished starting up the client...");
    let code = match rpc.start().await {
        Ok(()) => {
            info!(
                "Start notification successful. There may be a short wait before the server registers this client on the network."
            );
            return Ok(true);
        }
        Err(RpcError::Rejected(code)) => code,
        Err(error) => return Err(format!("Startup notification failed: {error}").into()),
    };
    warn!("Startup Failure: {code}");
    if code.starts_with("FAIL_CONNECT_TEST") {
        let (port, host) = {
            let settings = settings.read();
            (settings.port, settings.host.replace("::ffff:", ""))
        };
        notice(&[
            "The client has failed the external connectivity test.",
            "The server could not connect to the client, which usually means it is not publicly reachable from the internet.",
            &format!(
                "If you are behind a NAT and/or firewall, check that port {port} is open and forwarded to this computer."
            ),
            &format!("You may also want to check that {host} matches your public IPv4 address."),
            "Your outgoing and incoming IP address must be the same; the address above is your current outgoing IP as seen by the server.",
            "If your setup is using a non-transparent proxy, you may be able to fix this by starting the client with --disable-ip-origin-check",
            "This is mostly applicable if you are seeing 'Rejecting connection request during startup' errors referencing a local network IP.",
            "The client will remain running so you can diagnose firewall and port forwarding issues.",
            "Hit Ctrl+C to exit the program.",
        ]);
        return Ok(false);
    }
    if code.starts_with("FAIL_OTHER_CLIENT_CONNECTED") {
        notice(&[
            "The server detected that another client was already connected from this computer or local network.",
            "You can only have one client running per public IPv4 address.",
        ]);
    } else if code.starts_with("FAIL_CID_IN_USE") {
        notice(&[
            "The server detected that another client is already using this Client ID.",
            "If the client was not shut down properly and your IP changed, you may have to wait up to 24 hours for the old session to time out.",
            "If you want to run more than one client, you have to apply for additional Client IDs.",
        ]);
    }
    Err(format!("Startup Failure: {code}").into())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hath_fetch::{Fetcher, Local};
    use hath_protocol::sign::{Credentials, sha1_hex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    /// 一个客户端，它的 RPC 服务器是本机上的一台假的：不管问什么都答复 body。
    async fn client_of_a_server_answering(body: String) -> RpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    let read = socket.read(&mut buffer).await.unwrap();
                    assert!(read > 0, "request ended before its headers did");
                    head.extend_from_slice(&buffer[..read]);
                }
                let length = body.len();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", &address.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &address.port().to_string()).unwrap();
        let credentials = Credentials::new(12345, KEY).unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        RpcClient::new(credentials, Arc::new(RwLock::new(settings)), fetcher)
    }

    #[tokio::test]
    async fn a_login_goes_through_when_the_server_accepts_it() {
        let data = "\nport=4321";
        let accepted = format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}")));
        let rpc = client_of_a_server_answering(accepted).await;

        assert!(log_in(&rpc).await.unwrap());
    }

    #[tokio::test]
    async fn credentials_that_the_server_does_not_accept_may_be_swapped_for_others() {
        let rpc = client_of_a_server_answering("FAIL_CLIENT_KEY_INVALID".to_owned()).await;

        assert!(!log_in(&rpc).await.unwrap());
    }

    #[tokio::test]
    async fn a_place_that_is_not_supported_is_the_end_of_it() {
        let rpc = client_of_a_server_answering("FAIL_UNSUPPORTED_LOCATION".to_owned()).await;

        let error = log_in(&rpc).await.unwrap_err().to_string();
        assert!(error.contains("a country that H@H does not support"), "{error}");
    }

    #[tokio::test]
    async fn a_client_caught_in_a_startup_loop_waits_for_the_block_to_end() {
        let rpc = client_of_a_server_answering("FAIL_STARTUP_LOOP".to_owned()).await;

        // 立刻返回的话，守着本程序的东西就会马上把它再拉起来
        let waited = tokio::time::timeout(Duration::from_millis(500), log_in(&rpc)).await;
        assert!(waited.is_err(), "the login came back at once");
    }
}
