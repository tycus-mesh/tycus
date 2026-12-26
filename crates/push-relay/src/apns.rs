//! Apple Push Notification service (APNs) HTTP/2 client and ES256 JWT provider.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use serde::Deserialize;
use zeroize::Zeroizing;

/// Fixed, caller-independent APNs alert payload (`spec/push.md` §1).
pub const APNS_PAYLOAD: &str = r#"{"aps":{"alert":{"title":"Tycus","body":"New message"},"sound":"default","content-available":1}}"#;
pub const APNS_COLLAPSE_ID: &str = "tycus-msg";
pub const APNS_PUSH_TYPE: &str = "alert";
pub const APNS_PRIORITY: &str = "10";

/// Apple permits provider JWTs up to 60 minutes old; refresh after 50 minutes.
pub const JWT_CACHE_TTL: Duration = Duration::from_secs(50 * 60);

const APNS_PROD_HOST: &str = "api.push.apple.com";
const APNS_SANDBOX_HOST: &str = "api.sandbox.push.apple.com";
const APNS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_APNS_RESPONSE_BYTES: usize = 4096;

/// Outcome of delivering a push notification to APNs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApnsOutcome {
    /// APNs accepted the notification (`200 OK`).
    Delivered,
    /// APNs reported the device token is permanently invalid (`410` or `400 BadDeviceToken` /
    /// `DeviceTokenNotForTopic`). Caller must delete the registration and return `410 Gone`.
    Unregistered,
    /// APNs throttled delivery (`429 Too Many Requests`). Retain registration.
    RateLimited { retry_after: Option<u64> },
    /// Upstream network/TLS/HTTP/2/5xx/unexpected error. Retain registration and return `502`.
    TransientError(String),
}

/// Abstract APNs transport so tests can substitute an in-process mock.
pub trait ApnsClient: Send + Sync + 'static {
    fn send<'a>(
        &'a self,
        apns_token: &'a str,
        sandbox: bool,
        payload: &'a str,
    ) -> Pin<Box<dyn Future<Output = ApnsOutcome> + Send + 'a>>;
}

struct CachedJwt {
    token: String,
    minted_at: Instant,
}

/// ES256 provider JWT signer and 50-minute cache for APNs.
pub struct JwtProvider {
    signing_key: SigningKey,
    encoded_header: String,
    team_id: String,
    cache: Mutex<Option<CachedJwt>>,
}

impl JwtProvider {
    /// Load an Apple `.p8` PKCS#8 private key from disk.
    pub fn from_key_file(path: &Path, key_id: String, team_id: String) -> Result<Self> {
        let pem = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("read APNs .p8 key file {}", path.display()))?,
        );
        Self::from_pkcs8_pem(&pem, key_id, team_id)
    }

    /// Construct a JWT provider from an in-memory PKCS#8 PEM string (`.p8`).
    pub fn from_pkcs8_pem(pem: &str, key_id: String, team_id: String) -> Result<Self> {
        let signing_key = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|e| anyhow::anyhow!("parse APNs PKCS#8 P-256 private key: {e}"))?;
        let header_json = serde_json::json!({
            "alg": "ES256",
            "kid": key_id,
        })
        .to_string();
        let encoded_header = BASE64URL_NOPAD.encode(header_json.as_bytes());
        Ok(Self {
            signing_key,
            encoded_header,
            team_id,
            cache: Mutex::new(None),
        })
    }

    /// Sign a fresh ES256 compact JWS for the given Unix timestamp `iat`.
    pub fn sign_at(&self, iat_unix_secs: u64) -> String {
        let claims_json = serde_json::json!({
            "iss": self.team_id,
            "iat": iat_unix_secs,
        })
        .to_string();
        let encoded_claims = BASE64URL_NOPAD.encode(claims_json.as_bytes());
        let signing_input = format!("{}.{}", self.encoded_header, encoded_claims);
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let encoded_sig = BASE64URL_NOPAD.encode(&sig.to_bytes());
        format!("{signing_input}.{encoded_sig}")
    }

    /// Return a cached JWT if younger than [`JWT_CACHE_TTL`], otherwise mint and cache a new one.
    pub fn get_token(&self) -> String {
        let now_instant = Instant::now();
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.get_token_at(now_instant, unix_secs)
    }

    /// Deterministic version of [`Self::get_token`] for tests.
    pub fn get_token_at(&self, now: Instant, iat_unix_secs: u64) -> String {
        let mut guard = self.cache.lock().expect("JWT cache mutex poisoned");
        if let Some(cached) = guard.as_ref()
            && now.saturating_duration_since(cached.minted_at) < JWT_CACHE_TTL
        {
            return cached.token.clone();
        }
        let token = self.sign_at(iat_unix_secs);
        *guard = Some(CachedJwt {
            token: token.clone(),
            minted_at: now,
        });
        token
    }

    /// Drop the cached JWT only if it matches `used_token` (e.g. after APNs returns
    /// `403 ExpiredProviderToken`), preventing concurrent requests from evicting a
    /// freshly minted token.
    pub fn invalidate_if_matches(&self, used_token: &str) {
        let mut guard = self.cache.lock().expect("JWT cache mutex poisoned");
        if guard.as_ref().is_some_and(|c| c.token == used_token) {
            *guard = None;
        }
    }

    /// Return the corresponding verifying key (primarily for tests).
    pub fn verifying_key(&self) -> p256::ecdsa::VerifyingKey {
        *self.signing_key.verifying_key()
    }
}

/// Production HTTP/2 APNs client backed by `hyper` + `rustls` (`ring` + `webpki-roots`).
pub struct Http2ApnsClient {
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
    jwt: JwtProvider,
    topic: HeaderValue,
}

impl Http2ApnsClient {
    pub fn new(jwt: JwtProvider, topic: &str) -> Result<Self> {
        let topic_header = HeaderValue::from_str(topic)
            .with_context(|| format!("invalid apns-topic header value: {topic:?}"))?;
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
            .context("configure rustls ring provider with webpki roots")?
            .https_only()
            .enable_http2()
            .build();
        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .http2_only(true)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .build(https);
        Ok(Self {
            client,
            jwt,
            topic: topic_header,
        })
    }

    async fn send_inner(&self, apns_token: &str, sandbox: bool, payload: &str) -> ApnsOutcome {
        let host = if sandbox {
            APNS_SANDBOX_HOST
        } else {
            APNS_PROD_HOST
        };
        let uri = format!("https://{host}/3/device/{apns_token}");
        let jwt = self.jwt.get_token();
        let auth_value = match HeaderValue::from_str(&format!("bearer {jwt}")) {
            Ok(v) => v,
            Err(e) => return ApnsOutcome::TransientError(format!("build auth header: {e}")),
        };

        let req = match Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::AUTHORIZATION, auth_value)
            .header("apns-topic", self.topic.clone())
            .header("apns-push-type", APNS_PUSH_TYPE)
            .header("apns-priority", APNS_PRIORITY)
            .header("apns-collapse-id", APNS_COLLAPSE_ID)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::copy_from_slice(payload.as_bytes())))
        {
            Ok(r) => r,
            Err(e) => return ApnsOutcome::TransientError(format!("build APNs request: {e}")),
        };

        let resp = match tokio::time::timeout(APNS_REQUEST_TIMEOUT, self.client.request(req)).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return ApnsOutcome::TransientError(format!("APNs transport error: {e}")),
            Err(_) => return ApnsOutcome::TransientError("APNs request timed out".to_string()),
        };

        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let body_bytes = match tokio::time::timeout(
            APNS_REQUEST_TIMEOUT,
            Limited::new(resp.into_body(), MAX_APNS_RESPONSE_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(collected)) => collected.to_bytes(),
            _ => Bytes::new(),
        };

        let reason = parse_apns_reason(&body_bytes);
        classify_apns_response(status, reason.as_deref(), retry_after, &self.jwt, &jwt)
    }
}

impl ApnsClient for Http2ApnsClient {
    fn send<'a>(
        &'a self,
        apns_token: &'a str,
        sandbox: bool,
        payload: &'a str,
    ) -> Pin<Box<dyn Future<Output = ApnsOutcome> + Send + 'a>> {
        Box::pin(self.send_inner(apns_token, sandbox, payload))
    }
}

#[derive(Deserialize)]
struct ApnsErrorBody {
    reason: Option<String>,
}

pub(crate) fn parse_apns_reason(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    serde_json::from_slice::<ApnsErrorBody>(body)
        .ok()
        .and_then(|b| b.reason)
}

pub(crate) fn classify_apns_response(
    status: StatusCode,
    reason: Option<&str>,
    retry_after: Option<u64>,
    jwt: &JwtProvider,
    used_jwt: &str,
) -> ApnsOutcome {
    match status {
        StatusCode::OK => ApnsOutcome::Delivered,
        StatusCode::GONE => ApnsOutcome::Unregistered,
        StatusCode::BAD_REQUEST
            if matches!(reason, Some("BadDeviceToken" | "DeviceTokenNotForTopic")) =>
        {
            ApnsOutcome::Unregistered
        }
        StatusCode::FORBIDDEN if reason == Some("ExpiredProviderToken") => {
            jwt.invalidate_if_matches(used_jwt);
            ApnsOutcome::TransientError("APNs 403 ExpiredProviderToken".to_string())
        }
        StatusCode::TOO_MANY_REQUESTS => ApnsOutcome::RateLimited { retry_after },
        other => {
            let detail = reason.unwrap_or("unknown");
            ApnsOutcome::TransientError(format!("APNs HTTP {} ({detail})", other.as_u16()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier as _;
    use p256::pkcs8::EncodePrivateKey as _;

    fn test_pem_key() -> (SigningKey, String) {
        let mut raw = [0u8; 32];
        raw[31] = 7;
        let sk = SigningKey::from_bytes(&raw.into()).expect("valid test scalar");
        let pem = sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("encode pkcs8 pem")
            .to_string();
        (sk, pem)
    }

    #[test]
    fn jwt_es256_sign_and_verify() {
        let (sk, pem) = test_pem_key();
        let provider = JwtProvider::from_pkcs8_pem(&pem, "KEYID12345".into(), "TEAM123456".into())
            .expect("load pem");

        let jwt = provider.sign_at(1_700_000_000);
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(
            parts.len(),
            3,
            "compact JWS must have 3 dot-separated parts"
        );

        let header: serde_json::Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(parts[0].as_bytes()).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KEYID12345");

        let claims: serde_json::Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(parts[1].as_bytes()).unwrap()).unwrap();
        assert_eq!(claims["iss"], "TEAM123456");
        assert_eq!(claims["iat"], 1_700_000_000);

        let sig_bytes = BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap();
        assert_eq!(
            sig_bytes.len(),
            64,
            "ES256 JWS signature must be raw 64B r||s"
        );
        let sig = Signature::from_slice(&sig_bytes).expect("valid raw P-256 signature");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        sk.verifying_key()
            .verify(signing_input.as_bytes(), &sig)
            .expect("JWT ES256 signature must verify");
        assert_eq!(provider.verifying_key(), *sk.verifying_key());
    }

    #[test]
    fn jwt_loads_apple_p8_without_embedded_public_key() {
        // Construct a PKCS#8 v1 PrivateKeyInfo wrapping an RFC 5915 ECPrivateKey with
        // ONLY version=1 and the 32-byte privateKey OCTET STRING (no [1] publicKey),
        // matching real Apple Developer Portal AuthKey_*.p8 files.
        let scalar: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        // Inner ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING (32 bytes) }
        // 30 25 02 01 01 04 20 <32 bytes>
        let mut ec_priv = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
        ec_priv.extend_from_slice(&scalar);
        // AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
        let alg_id: &[u8] = &[
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        // PrivateKeyInfo: SEQUENCE { INTEGER 0, alg_id, OCTET STRING ec_priv }
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x02, 0x01, 0x00]);
        inner.extend_from_slice(alg_id);
        inner.push(0x04);
        inner.push(u8::try_from(ec_priv.len()).unwrap());
        inner.extend_from_slice(&ec_priv);
        let mut der = vec![0x30, u8::try_from(inner.len()).unwrap()];
        der.extend_from_slice(&inner);

        let pem =
            p256::pkcs8::der::pem::encode_string("PRIVATE KEY", p256::pkcs8::LineEnding::LF, &der)
                .expect("encode PKCS#8 PEM");

        let provider = JwtProvider::from_pkcs8_pem(&pem, "APPLE12345".into(), "TEAM999999".into())
            .expect("Apple .p8 without publicKey must parse");
        let jwt = provider.sign_at(1_700_000_123);
        let parts: Vec<&str> = jwt.split('.').collect();
        let sig_bytes = BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let expected_sk = SigningKey::from_bytes(&scalar.into()).unwrap();
        expected_sk
            .verifying_key()
            .verify(signing_input.as_bytes(), &sig)
            .expect("signature from Apple-format .p8 must verify");
    }

    #[test]
    fn jwt_caches_for_50_minutes_and_invalidates() {
        let (_, pem) = test_pem_key();
        let provider =
            JwtProvider::from_pkcs8_pem(&pem, "KEYID12345".into(), "TEAM123456".into()).unwrap();

        let t0 = Instant::now();
        let tok1 = provider.get_token_at(t0, 1_700_000_000);
        let tok2 = provider.get_token_at(t0 + Duration::from_secs(49 * 60 + 59), 1_700_002_999);
        assert_eq!(tok1, tok2, "JWT must be reused within 50 minutes");

        let tok3 = provider.get_token_at(t0 + JWT_CACHE_TTL, 1_700_003_000);
        assert_ne!(tok1, tok3, "JWT must refresh at 50 minutes");

        // Non-matching invalidate must leave cache intact; matching invalidate forces re-signing.
        provider.invalidate_if_matches("unrelated-token");
        let tok3_still =
            provider.get_token_at(t0 + JWT_CACHE_TTL + Duration::from_secs(1), 1_700_003_001);
        assert_eq!(tok3, tok3_still);

        provider.invalidate_if_matches(&tok3);
        let tok4 =
            provider.get_token_at(t0 + JWT_CACHE_TTL + Duration::from_secs(2), 1_700_003_002);
        assert_ne!(tok3, tok4, "matching invalidate must force re-signing");
    }

    #[test]
    fn apns_response_classification() {
        let (_, pem) = test_pem_key();
        let jwt =
            JwtProvider::from_pkcs8_pem(&pem, "KEYID12345".into(), "TEAM123456".into()).unwrap();
        let t0 = Instant::now();
        let first = jwt.get_token_at(t0, 1_700_000_000);

        assert_eq!(
            classify_apns_response(StatusCode::OK, None, None, &jwt, &first),
            ApnsOutcome::Delivered
        );
        assert_eq!(
            classify_apns_response(StatusCode::GONE, Some("Unregistered"), None, &jwt, &first),
            ApnsOutcome::Unregistered
        );
        assert_eq!(
            classify_apns_response(
                StatusCode::BAD_REQUEST,
                Some("BadDeviceToken"),
                None,
                &jwt,
                &first
            ),
            ApnsOutcome::Unregistered
        );
        assert_eq!(
            classify_apns_response(
                StatusCode::BAD_REQUEST,
                Some("DeviceTokenNotForTopic"),
                None,
                &jwt,
                &first
            ),
            ApnsOutcome::Unregistered
        );
        assert!(matches!(
            classify_apns_response(
                StatusCode::BAD_REQUEST,
                Some("BadTopic"),
                None,
                &jwt,
                &first
            ),
            ApnsOutcome::TransientError(_)
        ));
        assert_eq!(
            classify_apns_response(StatusCode::TOO_MANY_REQUESTS, None, Some(30), &jwt, &first),
            ApnsOutcome::RateLimited {
                retry_after: Some(30)
            }
        );
        // Stale-token 403 must not evict a different cached JWT.
        assert!(matches!(
            classify_apns_response(
                StatusCode::FORBIDDEN,
                Some("ExpiredProviderToken"),
                None,
                &jwt,
                "older-jwt"
            ),
            ApnsOutcome::TransientError(_)
        ));
        assert_eq!(
            jwt.get_token_at(t0 + Duration::from_secs(1), 1_700_000_001),
            first
        );

        // Matching-token 403 ExpiredProviderToken must invalidate the cached JWT.
        assert!(matches!(
            classify_apns_response(
                StatusCode::FORBIDDEN,
                Some("ExpiredProviderToken"),
                None,
                &jwt,
                &first
            ),
            ApnsOutcome::TransientError(_)
        ));
        let second = jwt.get_token_at(t0 + Duration::from_secs(2), 1_700_000_002);
        assert_ne!(first, second);
    }

    #[test]
    fn http2_apns_client_constructs_with_ring_and_webpki_roots() {
        let (_, pem) = test_pem_key();
        let jwt =
            JwtProvider::from_pkcs8_pem(&pem, "KEYID12345".into(), "TEAM123456".into()).unwrap();
        let _client =
            Http2ApnsClient::new(jwt, "com.circuitdojo.tycus").expect("build Http2ApnsClient");
    }
}
