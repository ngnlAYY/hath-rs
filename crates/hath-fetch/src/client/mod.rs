//! 出站的 HTTP 客户端。RPC 不走这里：它有自己的重试和换服务器的规矩。

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hath_protocol::CLIENT_VERSION;
use rustls::{ClientConfig, RootCertStore};

/// 与官方客户端相同的连接时限。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 对方这么久不发来任何数据就放弃。
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// 一次下载没有成功的原因。
#[derive(Debug)]
pub struct FetchError {
    reason: String,
    status: Option<u16>,
}

impl FetchError {
    /// 对方答复的 HTTP 状态码；请求根本没有得到答复时是 None。
    pub fn status(&self) -> Option<u16> {
        self.status
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Error for FetchError {}

impl From<reqwest::Error> for FetchError {
    fn from(error: reqwest::Error) -> Self {
        // 地址里往往带着签名，不让它进日志
        let error = error.without_url();
        // reqwest 自己的说明往往只有“请求失败”，真正的原因在更里面
        let mut reason = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            reason.push_str(&format!(": {cause}"));
            source = cause.source();
        }
        Self {
            reason,
            status: error.status().map(|status| status.as_u16()),
        }
    }
}

impl From<rustls::Error> for FetchError {
    fn from(error: rustls::Error) -> Self {
        Self {
            reason: error.to_string(),
            status: None,
        }
    }
}

pub struct Fetcher {
    direct: reqwest::Client,
    /// 设置了图片代理时，经它出去的客户端。
    proxied: Option<reqwest::Client>,
}

impl Fetcher {
    /// proxy 是图片代理的地址，例如 socks5h://127.0.0.1:1080 或 http://127.0.0.1:8080。
    pub fn new(proxy: Option<&str>) -> Result<Self, FetchError> {
        let proxied = match proxy {
            Some(proxy) => Some(client(Some(reqwest::Proxy::all(proxy)?))?),
            None => None,
        };
        Ok(Self {
            direct: client(None)?,
            proxied,
        })
    }

    /// 发起一次 GET，对方的响应头回来后返回。与官方客户端一样，不声明正文长度的响应不收。
    ///
    /// limit 是整个请求的时限，读正文的时间也算在内。via_proxy 表示有图片代理时走代理。
    pub async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limit: Duration,
        via_proxy: bool,
    ) -> Result<Incoming, FetchError> {
        let client = match &self.proxied {
            Some(proxied) if via_proxy => proxied,
            _ => &self.direct,
        };
        let mut request = client.get(url).timeout(limit);
        for &(name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await?.error_for_status()?;
        let length = response.content_length().ok_or_else(|| FetchError {
            reason: "the remote host did not send Content-Length".to_owned(),
            status: None,
        })?;
        Ok(Incoming { response, length })
    }
}

fn client(proxy: Option<reqwest::Proxy>) -> Result<reqwest::Client, FetchError> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let builder = reqwest::Client::builder()
        .user_agent(format!("Hentai@Home {CLIENT_VERSION}"))
        .tls_backend_preconfigured(tls)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        // 与官方客户端一样，每个请求用一条新连接
        .pool_max_idle_per_host(0);
    let builder = match proxy {
        Some(proxy) => builder.proxy(proxy),
        // 不理会环境变量里的代理：只有明确设置的图片代理才算数
        None => builder.no_proxy(),
    };
    Ok(builder.build()?)
}

/// 一个正在到来的响应。
pub struct Incoming {
    response: reqwest::Response,
    length: u64,
}

impl Incoming {
    /// 对方声明的正文长度。正文不足这个长度就断了的话，chunk 会报错。
    pub fn length(&self) -> u64 {
        self.length
    }

    /// 正文的下一块；None 表示正文结束。
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
        Ok(self.response.chunk().await?)
    }
}
