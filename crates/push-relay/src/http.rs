//! HTTP server and request handlers for `tycus-push` (`spec/push.md` §2).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use data_encoding::HEXLOWER;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::apns::{APNS_PAYLOAD, ApnsClient, ApnsOutcome};
use crate::config::ServerConfig;
use crate::ratelimit::RateLimiter;
use crate::store::{PushStore, hash_auth_token};

/// Maximum body size on `POST /v1/register`.
pub const MAX_REGISTER_BODY_BYTES: usize = 1024;
/// Maximum body size on `POST /v1/notify/{push_id}` and `DELETE /v1/register/{push_id}`.
pub const MAX_NOTIFY_BODY_BYTES: usize = 256;

/// Bounds concurrent active TCP connections to prevent descriptor exhaustion.
const MAX_CONCURRENT_CONNECTIONS: usize = 1024;

/// Shared relay state across all HTTP connections.
pub struct AppState<A: ApnsClient> {
    pub config: ServerConfig,
    pub store: Arc<PushStore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub apns: Arc<A>,
}

#[derive(Deserialize)]
struct RegisterRequest {
    apns_token: String,
    #[serde(default)]
    sandbox: bool,
}

#[derive(Serialize)]
struct RegisterResponse {
    push_id: String,
    push_url: String,
    auth_token: String,
}

/// Serve the HTTP push relay on an already-bound `TcpListener` until `shutdown` resolves.
pub async fn serve_with_listener<A, F>(
    listener: TcpListener,
    state: Arc<AppState<A>>,
    shutdown: F,
) -> Result<()>
where
    A: ApnsClient,
    F: Future<Output = ()> + Send + 'static,
{
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("tycus-push: accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let permit = match Arc::clone(&conn_limit).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let mut builder = Http1Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(state.config.header_read_timeout)
                        .keep_alive(true);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_request(req, peer_addr, state).await,
                            )
                        }
                    });
                    let _ = builder.serve_connection(io, service).await;
                });
            }
        }
    }

    Ok(())
}

/// Bind `state.config.listen` and run the server until `shutdown` resolves.
pub async fn serve<A, F>(state: Arc<AppState<A>>, shutdown: F) -> Result<()>
where
    A: ApnsClient,
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(state.config.listen)
        .await
        .with_context(|| format!("bind HTTP listener on {}", state.config.listen))?;
    serve_with_listener(listener, state, shutdown).await
}

async fn handle_request<A: ApnsClient>(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<AppState<A>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if path == "/healthz" {
        return match method {
            Method::GET => text_response(StatusCode::OK, "ok\n"),
            _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        };
    }

    if path == "/v1/register" {
        return match method {
            Method::POST => handle_register(req, peer_addr, state).await,
            _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        };
    }

    if let Some(push_id) = path.strip_prefix("/v1/register/") {
        if push_id.is_empty() || push_id.contains('/') {
            return empty_response(StatusCode::NOT_FOUND);
        }
        return match method {
            Method::DELETE => handle_delete(req, peer_addr, push_id.to_string(), state).await,
            _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        };
    }

    if let Some(push_id) = path.strip_prefix("/v1/notify/") {
        if push_id.is_empty() || push_id.contains('/') {
            return empty_response(StatusCode::NOT_FOUND);
        }
        return match method {
            Method::POST => handle_notify(req, peer_addr, push_id.to_string(), state).await,
            _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        };
    }

    empty_response(StatusCode::NOT_FOUND)
}

async fn handle_register<A: ApnsClient>(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<AppState<A>>,
) -> Response<Full<Bytes>> {
    let client_ip = extract_client_ip(
        req.headers(),
        peer_addr,
        state.config.trust_proxy_header.as_ref(),
    );

    let body = match read_body_limited(req, MAX_REGISTER_BODY_BYTES, state.config.body_read_timeout)
        .await
    {
        Ok(b) => b,
        Err(status) => return body_error_response(status),
    };

    if let Err(retry_after) = state.rate_limiter.check_register_ip(client_ip) {
        return rate_limited_response(Some(retry_after));
    }

    let parsed: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return empty_response(StatusCode::BAD_REQUEST),
    };

    let Some(apns_token) = validate_apns_token(&parsed.apns_token) else {
        return empty_response(StatusCode::BAD_REQUEST);
    };

    let mut push_id_raw = [0u8; 16];
    let mut auth_token_raw = Zeroizing::new([0u8; 32]);
    {
        let mut rng = rand::rng();
        rng.fill_bytes(&mut push_id_raw);
        rng.fill_bytes(auth_token_raw.as_mut());
    }

    let push_id = HEXLOWER.encode(&push_id_raw);
    let auth_token = Zeroizing::new(HEXLOWER.encode(auth_token_raw.as_ref()));
    let token_hash = hash_auth_token(&auth_token);
    let now = unix_now_secs();

    let store = Arc::clone(&state.store);
    let push_id_db = push_id.clone();
    let sandbox = parsed.sandbox;
    let db_res = tokio::task::spawn_blocking(move || {
        store.register(&push_id_db, &token_hash, &apns_token, sandbox, now)
    })
    .await;

    match db_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            eprintln!("tycus-push: register store error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Err(e) => {
            eprintln!("tycus-push: register task join error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    let resp_body = RegisterResponse {
        push_url: format!("{}/v1/notify/{}", state.config.public_url, push_id),
        push_id,
        auth_token: auth_token.to_string(),
    };

    json_response(StatusCode::OK, &resp_body)
}

async fn handle_delete<A: ApnsClient>(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    push_id: String,
    state: Arc<AppState<A>>,
) -> Response<Full<Bytes>> {
    let client_ip = extract_client_ip(
        req.headers(),
        peer_addr,
        state.config.trust_proxy_header.as_ref(),
    );
    let bearer = parse_bearer_token(req.headers()).map(|t| Zeroizing::new(t.to_string()));

    if let Err(status) =
        read_body_limited(req, MAX_NOTIFY_BODY_BYTES, state.config.body_read_timeout).await
    {
        return body_error_response(status);
    }

    if let Err(retry_after) = state.rate_limiter.check_notify_ip(client_ip) {
        return rate_limited_response(Some(retry_after));
    }

    let Some(bearer) = bearer else {
        return empty_response(StatusCode::UNAUTHORIZED);
    };

    if !is_valid_push_id(&push_id) {
        return empty_response(StatusCode::NOT_FOUND);
    }

    let store = Arc::clone(&state.store);
    let push_id_lookup = push_id.clone();
    let reg = match tokio::task::spawn_blocking(move || store.get(&push_id_lookup)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return empty_response(StatusCode::NOT_FOUND),
        Ok(Err(e)) => {
            eprintln!("tycus-push: delete lookup error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Err(e) => {
            eprintln!("tycus-push: delete task join error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if !reg.verify_token(&bearer) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }

    let store = Arc::clone(&state.store);
    let push_id_del = push_id.clone();
    match tokio::task::spawn_blocking(move || store.delete(&push_id_del)).await {
        Ok(Ok(_)) => {
            state.rate_limiter.remove_device(&push_id);
            empty_response(StatusCode::NO_CONTENT)
        }
        Ok(Err(e)) => {
            eprintln!("tycus-push: delete store error: {e}");
            empty_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(e) => {
            eprintln!("tycus-push: delete task join error: {e}");
            empty_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

async fn handle_notify<A: ApnsClient>(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    push_id: String,
    state: Arc<AppState<A>>,
) -> Response<Full<Bytes>> {
    let client_ip = extract_client_ip(
        req.headers(),
        peer_addr,
        state.config.trust_proxy_header.as_ref(),
    );
    let bearer = parse_bearer_token(req.headers()).map(|t| Zeroizing::new(t.to_string()));

    // Enforce 256-byte limit and discard body completely (never forward caller content).
    if let Err(status) =
        read_body_limited(req, MAX_NOTIFY_BODY_BYTES, state.config.body_read_timeout).await
    {
        return body_error_response(status);
    }

    if let Err(retry_after) = state.rate_limiter.check_notify_ip(client_ip) {
        return rate_limited_response(Some(retry_after));
    }

    let Some(bearer) = bearer else {
        return empty_response(StatusCode::UNAUTHORIZED);
    };

    if !is_valid_push_id(&push_id) {
        return empty_response(StatusCode::GONE);
    }

    let store = Arc::clone(&state.store);
    let push_id_lookup = push_id.clone();
    let reg = match tokio::task::spawn_blocking(move || store.get(&push_id_lookup)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return empty_response(StatusCode::GONE),
        Ok(Err(e)) => {
            eprintln!("tycus-push: notify lookup error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Err(e) => {
            eprintln!("tycus-push: notify task join error: {e}");
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if !reg.verify_token(&bearer) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }

    if let Err(retry_after) = state.rate_limiter.check_notify_device(&push_id) {
        return rate_limited_response(Some(retry_after));
    }

    match state
        .apns
        .send(&reg.apns_token, reg.sandbox, APNS_PAYLOAD)
        .await
    {
        ApnsOutcome::Delivered => {
            let store = Arc::clone(&state.store);
            let push_id_touch = push_id.clone();
            let now = unix_now_secs();
            let _ = tokio::task::spawn_blocking(move || store.touch_last_used(&push_id_touch, now))
                .await;
            empty_response(StatusCode::NO_CONTENT)
        }
        ApnsOutcome::Unregistered => {
            let store = Arc::clone(&state.store);
            let push_id_evict = push_id.clone();
            let _ = tokio::task::spawn_blocking(move || store.delete(&push_id_evict)).await;
            state.rate_limiter.remove_device(&push_id);
            eprintln!(
                "tycus-push: evicted invalid device token for push_id={}..",
                push_id_prefix(&push_id)
            );
            empty_response(StatusCode::GONE)
        }
        ApnsOutcome::RateLimited { retry_after } => rate_limited_response(retry_after),
        ApnsOutcome::TransientError(err) => {
            eprintln!(
                "tycus-push: APNs delivery failed for push_id={}..: {err}",
                push_id_prefix(&push_id)
            );
            empty_response(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Validate an APNs hex device token: ASCII hex only, even length, 64..=256 hex chars
/// (32..=128 bytes). Returns the normalized lowercase hex string.
pub fn validate_apns_token(token: &str) -> Option<String> {
    let len = token.len();
    if !(64..=256).contains(&len) || !len.is_multiple_of(2) {
        return None;
    }
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

/// Validate a `push_id`: 32 lowercase ASCII hex characters (16 bytes).
pub fn is_valid_push_id(push_id: &str) -> bool {
    push_id.len() == 32
        && push_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse `Authorization: Bearer <token>` (case-insensitive scheme).
pub fn parse_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = value.to_str().ok()?;
    if raw.len() <= 7 || !raw[..6].eq_ignore_ascii_case("bearer") || raw.as_bytes()[6] != b' ' {
        return None;
    }
    let token = &raw[7..];
    if token.is_empty()
        || token.len() > 256
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(token)
}

/// Determine client IP for per-IP rate limiting.
///
/// When `trust_proxy_header` is set, inspects ONLY the last occurrence of that header
/// (the one appended/set by the trusted local reverse proxy) and ONLY its rightmost
/// comma-separated token, canonicalizing IPv4-mapped IPv6 addresses. If missing or
/// unparseable, falls back directly to the canonicalized TCP peer socket IP without
/// consulting earlier attacker-controlled tokens.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    trust_proxy_header: Option<&HeaderName>,
) -> IpAddr {
    if let Some(header_name) = trust_proxy_header
        && let Some(val) = headers
            .get_all(header_name)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
        && let Some(last_entry) = val.rsplit(',').next()
        && let Ok(ip) = last_entry.trim().parse::<IpAddr>()
    {
        return ip.to_canonical();
    }
    peer_addr.ip().to_canonical()
}

async fn read_body_limited(
    req: Request<Incoming>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Bytes, StatusCode> {
    if let Some(cl) = req.headers().get(http::header::CONTENT_LENGTH) {
        let Ok(cl_str) = cl.to_str() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let Ok(len) = cl_str.trim().parse::<u64>() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if len > max_bytes as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    match tokio::time::timeout(timeout, Limited::new(req.into_body(), max_bytes).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) => {
            if err.is::<LengthLimitError>() {
                Err(StatusCode::PAYLOAD_TOO_LARGE)
            } else {
                Err(StatusCode::BAD_REQUEST)
            }
        }
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

fn body_error_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .expect("static response builder")
}

fn push_id_prefix(push_id: &str) -> &str {
    &push_id[..push_id.len().min(8)]
}

fn unix_now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("static response builder")
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("static response builder")
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(value).expect("serialize JSON response");
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .expect("static response builder")
}

fn rate_limited_response(retry_after: Option<u64>) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(StatusCode::TOO_MANY_REQUESTS);
    if let Some(secs) = retry_after {
        builder = builder.header(http::header::RETRY_AFTER, secs.max(1).to_string());
    }
    builder
        .body(Full::new(Bytes::new()))
        .expect("static response builder")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn apns_token_validation() {
        let valid64 = "AbCdEf01".repeat(8);
        assert_eq!(validate_apns_token(&valid64), Some("abcdef01".repeat(8)));
        assert!(validate_apns_token(&"ff".repeat(128)).is_some()); // 256 hex chars
        assert!(validate_apns_token(&"ff".repeat(31)).is_none()); // 62 chars (too short)
        assert!(validate_apns_token(&format!("{}f", "ff".repeat(32))).is_none()); // 65 chars (odd)
        assert!(validate_apns_token(&"ff".repeat(129)).is_none()); // 258 chars (too long)
        assert!(validate_apns_token(&"gg".repeat(32)).is_none()); // non-hex
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(parse_bearer_token(&h), None);

        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok123"),
        );
        assert_eq!(parse_bearer_token(&h), Some("tok123"));

        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("bearer tok456"),
        );
        assert_eq!(parse_bearer_token(&h), Some("tok456"));

        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic abc"),
        );
        assert_eq!(parse_bearer_token(&h), None);

        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer "),
        );
        assert_eq!(parse_bearer_token(&h), None);

        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a b"),
        );
        assert_eq!(parse_bearer_token(&h), None);
    }

    #[test]
    fn client_ip_extraction_respects_trust_flag() {
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345));
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));

        // When untrusted, ignore header.
        assert_eq!(
            extract_client_ip(&h, peer, None),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // When trusted, use header.
        let hdr = HeaderName::from_static("x-real-ip");
        assert_eq!(
            extract_client_ip(&h, peer, Some(&hdr)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );

        // Comma-separated list picks rightmost token only; unparseable rightmost token
        // must NOT fall back to an earlier attacker-controlled token.
        h.insert(
            "x-real-ip",
            HeaderValue::from_static("198.51.100.1, 203.0.113.9"),
        );
        assert_eq!(
            extract_client_ip(&h, peer, Some(&hdr)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );
        h.insert(
            "x-real-ip",
            HeaderValue::from_static("198.51.100.1, not-an-ip"),
        );
        assert_eq!(
            extract_client_ip(&h, peer, Some(&hdr)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        h.insert("x-real-ip", HeaderValue::from_static("198.51.100.1, "));
        assert_eq!(
            extract_client_ip(&h, peer, Some(&hdr)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // Multiple occurrences of the header: use ONLY the last (proxy-appended) header.
        let mut multi = HeaderMap::new();
        multi.append("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        multi.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.50, 203.0.113.7"),
        );
        let xff = HeaderName::from_static("x-forwarded-for");
        assert_eq!(
            extract_client_ip(&multi, peer, Some(&xff)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
        );

        // If the last header is unparseable, fall back to peer rather than reading the first header.
        let mut multi_bad = HeaderMap::new();
        multi_bad.append("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        multi_bad.append("x-forwarded-for", HeaderValue::from_static("garbage"));
        assert_eq!(
            extract_client_ip(&multi_bad, peer, Some(&xff)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // IPv4-mapped IPv6 addresses are canonicalized to IPv4.
        h.insert("x-real-ip", HeaderValue::from_static("::ffff:203.0.113.5"));
        assert_eq!(
            extract_client_ip(&h, peer, Some(&hdr)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
    }
}
