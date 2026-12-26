//! CLI and configuration for `tycus-push`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use http::HeaderName;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7003";
pub const DEFAULT_APNS_TOPIC: &str = "com.circuitdojo.tycus";
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Zero-metadata APNs push relay for Tycus.
#[derive(Debug, Parser)]
#[command(name = "tycus-push", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP push relay server.
    Run(RunArgs),
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Address and port to bind the HTTP listener on.
    #[arg(long, env = "TYCUS_PUSH_LISTEN", default_value = DEFAULT_LISTEN)]
    pub listen: SocketAddr,

    /// Public base URL returned in `push_url` (e.g. `https://push.tycus.chat`).
    #[arg(long, env = "TYCUS_PUSH_PUBLIC_URL")]
    pub public_url: String,

    /// Path to the SQLite database file (created with 0600 permissions).
    #[arg(long, env = "TYCUS_PUSH_DB")]
    pub db: PathBuf,

    /// Path to the Apple APNs `.p8` PKCS#8 private key file.
    #[arg(long, env = "TYCUS_PUSH_APNS_KEY")]
    pub apns_key: PathBuf,

    /// 10-character Apple APNs Key ID (`kid`).
    #[arg(long, env = "TYCUS_PUSH_APNS_KEY_ID")]
    pub apns_key_id: String,

    /// 10-character Apple Developer Team ID (`iss`).
    #[arg(long, env = "TYCUS_PUSH_APNS_TEAM_ID")]
    pub apns_team_id: String,

    /// APNs topic (iOS bundle ID).
    #[arg(long, env = "TYCUS_PUSH_APNS_TOPIC", default_value = DEFAULT_APNS_TOPIC)]
    pub apns_topic: String,

    /// Optional reverse-proxy header containing the client IP (e.g. `X-Real-IP`).
    /// When unset, per-IP rate limiting uses the TCP peer socket IP.
    #[arg(long, env = "TYCUS_PUSH_TRUST_PROXY_HEADER")]
    pub trust_proxy_header: Option<String>,
}

/// Validated runtime configuration for the HTTP relay server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub public_url: String,
    pub trust_proxy_header: Option<HeaderName>,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
}

impl RunArgs {
    /// Validate all CLI / environment arguments and return the normalized [`ServerConfig`].
    pub fn validate(&self) -> Result<ServerConfig> {
        let public_url = normalize_public_url(&self.public_url)?;
        validate_apple_id("apns-key-id", &self.apns_key_id)?;
        validate_apple_id("apns-team-id", &self.apns_team_id)?;
        ensure!(
            !self.apns_topic.is_empty()
                && self.apns_topic.len() <= 255
                && self
                    .apns_topic
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "apns-topic must be a valid reverse-DNS bundle identifier"
        );

        let trust_proxy_header = match self.trust_proxy_header.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                ensure!(
                    !trimmed.is_empty(),
                    "trust-proxy-header must not be empty when set"
                );
                let name = HeaderName::from_bytes(trimmed.as_bytes())
                    .with_context(|| format!("invalid HTTP header name: {trimmed:?}"))?;
                Some(name)
            }
            None => None,
        };

        Ok(ServerConfig {
            listen: self.listen,
            public_url,
            trust_proxy_header,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        })
    }
}

pub fn normalize_public_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let uri: http::Uri = trimmed
        .parse()
        .with_context(|| format!("invalid public-url: {raw:?}"))?;
    match uri.scheme_str() {
        Some("https" | "http") => {}
        _ => bail!("public-url must use http:// or https:// scheme"),
    }
    ensure!(
        uri.authority().is_some(),
        "public-url must include a host authority"
    );
    ensure!(
        uri.query().is_none(),
        "public-url must not include a query string"
    );
    ensure!(
        !trimmed.contains('#'),
        "public-url must not include a fragment"
    );
    Ok(trimmed.to_string())
}

fn validate_apple_id(name: &str, value: &str) -> Result<()> {
    ensure!(
        value.len() == 10 && value.bytes().all(|b| b.is_ascii_alphanumeric()),
        "{name} must be exactly 10 ASCII alphanumeric characters"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_args() -> RunArgs {
        RunArgs {
            listen: DEFAULT_LISTEN.parse().unwrap(),
            public_url: "https://push.tycus.chat/".into(),
            db: PathBuf::from("/tmp/push.db"),
            apns_key: PathBuf::from("/tmp/AuthKey.p8"),
            apns_key_id: "ABCDE12345".into(),
            apns_team_id: "TEAM123456".into(),
            apns_topic: DEFAULT_APNS_TOPIC.into(),
            trust_proxy_header: Some("X-Real-IP".into()),
        }
    }

    #[test]
    fn validate_normalizes_url_and_header() {
        let cfg = sample_args().validate().unwrap();
        assert_eq!(cfg.public_url, "https://push.tycus.chat");
        assert_eq!(
            cfg.trust_proxy_header.as_ref().map(HeaderName::as_str),
            Some("x-real-ip")
        );
    }

    #[test]
    fn validate_rejects_bad_inputs() {
        let mut a = sample_args();
        a.public_url = "ftp://push.tycus.chat".into();
        assert!(a.validate().is_err());

        let mut a = sample_args();
        a.public_url = "https://push.tycus.chat?foo=bar".into();
        assert!(a.validate().is_err());

        let mut a = sample_args();
        a.apns_key_id = "SHORT".into();
        assert!(a.validate().is_err());

        let mut a = sample_args();
        a.apns_team_id = "BAD-CHAR!!".into();
        assert!(a.validate().is_err());

        let mut a = sample_args();
        a.apns_topic = "bad topic".into();
        assert!(a.validate().is_err());
    }
}
