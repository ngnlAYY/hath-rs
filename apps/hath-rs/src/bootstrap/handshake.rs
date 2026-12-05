//! Server handshake stages: server_stat clock sync, client_login, and client_start registration.

use std::error::Error;
use std::time::Duration;

use crate::rpc::RpcClient;
use hath_protocol::CLIENT_BUILD;
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tracing::{info, warn};

use super::notice;

const STARTUP_LOOP_BLOCK: Duration = Duration::from_secs(900);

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
    use crate::rpc::mock::{closed_addr, http_reply, rpc_client, serve_http, signed_ok};

    use super::*;

    async fn mock_rpc(body: Vec<u8>) -> (RpcClient, std::sync::Arc<RwLock<Settings>>) {
        let (addr, _) = serve_http(move |_, _| http_reply(200, body.clone())).await;
        rpc_client(addr)
    }

    #[tokio::test]
    async fn contact_checks_builds_and_errors() {
        let (rpc, settings) = mock_rpc(signed_ok(&[
            &format!("min_client_build={}", CLIENT_BUILD),
            &format!("cur_client_build={}", CLIENT_BUILD + 1),
        ]))
        .await;
        contact(&rpc, &settings).await.unwrap();

        let (rpc, settings) =
            mock_rpc(signed_ok(&[&format!("min_client_build={}", CLIENT_BUILD + 1)])).await;
        let err = contact(&rpc, &settings).await.unwrap_err().to_string();
        assert!(err.contains("requires build"), "{err}");

        let (rpc, settings) = rpc_client(closed_addr());
        let err = contact(&rpc, &settings).await.unwrap_err().to_string();
        assert!(err.contains("Failed to get initial stats"), "{err}");
    }

    #[tokio::test]
    async fn log_in_handles_accept_reject_and_errors() {
        assert!(log_in(&mock_rpc(signed_ok(&["port=4321"])).await.0).await.unwrap());
        assert!(!log_in(&mock_rpc(b"FAIL_CLIENT_KEY_INVALID".to_vec()).await.0).await.unwrap());

        let err = log_in(&mock_rpc(b"FAIL_UNSUPPORTED_LOCATION".to_vec()).await.0)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("a country that H@H does not support"), "{err}");

        let err = log_in(&rpc_client(closed_addr()).0).await.unwrap_err().to_string();
        assert!(err.contains("Failed to log in"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn startup_loop_waits_before_failing() {
        let (rpc, _) = mock_rpc(b"FAIL_STARTUP_LOOP".to_vec()).await;
        let started = tokio::time::Instant::now();
        let err = log_in(&rpc).await.unwrap_err().to_string();
        assert!(err.contains("too many recent startup attempts"), "{err}");
        assert!(started.elapsed() >= STARTUP_LOOP_BLOCK);
    }

    #[tokio::test]
    async fn register_handles_success_and_all_rejections() {
        let (rpc, settings) = mock_rpc(signed_ok(&[])).await;
        assert!(register(&rpc, &settings).await.unwrap());

        let (rpc, settings) = mock_rpc(b"FAIL_CONNECT_TEST".to_vec()).await;
        settings.write().host = "::ffff:192.0.2.1".to_owned();
        settings.write().port = 4443;
        assert!(!register(&rpc, &settings).await.unwrap());

        for code in ["FAIL_OTHER_CLIENT_CONNECTED", "FAIL_CID_IN_USE", "FAIL_UNKNOWN"] {
            let (rpc, settings) = mock_rpc(code.as_bytes().to_vec()).await;
            let err = register(&rpc, &settings).await.unwrap_err().to_string();
            assert!(err.contains(code), "{err}");
        }

        let (rpc, settings) = rpc_client(closed_addr());
        let err = register(&rpc, &settings).await.unwrap_err().to_string();
        assert!(err.contains("Startup notification failed"), "{err}");
    }
}
