//! The node's transport for the command line: JSON-RPC over HTTP with ureq, to `ETH_RPC_URL`, and the system clock.
//!
//! The URL may carry an API key, so a failure is named by its kind, never by ureq's own text, which quotes the URL.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ark_core::Result;
use ark_core::node::{Host, Rpc};

pub struct Http {
    url: String,
    agent: ureq::Agent,
}

/// A node at `ETH_RPC_URL`.
pub fn from_env() -> Result<Rpc<Http>> {
    let url = std::env::var("ETH_RPC_URL").map_err(|_| "ETH_RPC_URL is not set".to_string())?;
    // ring, not aws-lc, for its smaller build: aws-lc wants cmake, and on some targets NASM or bindgen. rustls
    // marks ring's provider deprecated because it has no post-quantum key exchange. The link to the node is
    // classical TLS, which matters only for what the link carries that is secret, such as a key in the node's
    // URL: transactions are public once sent.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .build()
        .into();
    Ok(Rpc::new(Http { url, agent }))
}

impl Host for Http {
    async fn post(&self, body: String) -> std::result::Result<(u16, String), String> {
        let kind = |e: ureq::Error| match e {
            ureq::Error::StatusCode(code) => format!("HTTP {code}"),
            ureq::Error::Timeout(_) => "a timeout".into(),
            ureq::Error::HostNotFound => "an unknown host".into(),
            ureq::Error::ConnectionFailed => "a failed connection".into(),
            ureq::Error::Io(_) => "an I/O error".into(),
            ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "a TLS error".into(),
            _ => "a transport error".into(),
        };
        let mut response =
            self.agent.post(&self.url).header("content-type", "application/json").send(body).map_err(kind)?;
        let status = response.status().as_u16();
        let text = response.body_mut().with_config().limit(64 << 20).read_to_string().map_err(kind)?;
        Ok((status, text))
    }

    async fn sleep(&self, seconds: u64) {
        std::thread::sleep(Duration::from_secs(seconds));
    }

    fn now(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn label(&self) -> &str {
        "the node at ETH_RPC_URL"
    }
}
