//! End-to-end HTTP integration tests for `tycus-push` over loopback TCP with a mock APNs client.

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use push_relay::apns::{APNS_PAYLOAD, ApnsClient, ApnsOutcome};
use push_relay::config::{DEFAULT_BODY_READ_TIMEOUT, DEFAULT_HEADER_READ_TIMEOUT, ServerConfig};
use push_relay::http::{AppState, serve_with_listener};
use push_relay::ratelimit::RateLimiter;
use push_relay::store::PushStore;
use serde::Deserialize;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedPush {
    apns_token: String,
    sandbox: bool,
    payload: String,
}

struct MockApns {
    sent: Mutex<Vec<RecordedPush>>,
    outcomes: Mutex<VecDeque<ApnsOutcome>>,
}

impl MockApns {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            outcomes: Mutex::new(VecDeque::new()),
        }
    }

    fn push_outcome(&self, outcome: ApnsOutcome) {
        self.outcomes.lock().unwrap().push_back(outcome);
    }

    fn take_sent(&self) -> Vec<RecordedPush> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

impl ApnsClient for MockApns {
    fn send<'a>(
        &'a self,
        apns_token: &'a str,
        sandbox: bool,
        payload: &'a str,
    ) -> Pin<Box<dyn Future<Output = ApnsOutcome> + Send + 'a>> {
        self.sent.lock().unwrap().push(RecordedPush {
            apns_token: apns_token.to_string(),
            sandbox,
            payload: payload.to_string(),
        });
        let outcome = self
            .outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(ApnsOutcome::Delivered);
        Box::pin(async move { outcome })
    }
}

#[derive(Debug, Deserialize)]
struct RegisterResp {
    push_id: String,
    push_url: String,
    auth_token: String,
}

struct TestServer {
    addr: SocketAddr,
    apns: Arc<MockApns>,
    store: Arc<PushStore>,
    rate_limiter: Arc<RateLimiter>,
    client: Client<HttpConnector, Full<Bytes>>,
    _dir: TempDir,
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TestServer {
    async fn start(trust_proxy_header: Option<HeaderName>) -> Self {
        Self::start_with_timeouts(
            trust_proxy_header,
            DEFAULT_HEADER_READ_TIMEOUT,
            DEFAULT_BODY_READ_TIMEOUT,
        )
        .await
    }

    async fn start_with_timeouts(
        trust_proxy_header: Option<HeaderName>,
        header_read_timeout: Duration,
        body_read_timeout: Duration,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("push.db");
        let store = Arc::new(PushStore::open(&db_path).unwrap());
        let apns = Arc::new(MockApns::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let rate_limiter = Arc::new(RateLimiter::new());
        let state = Arc::new(AppState {
            config: ServerConfig {
                listen: addr,
                public_url: "https://push.tycus.chat".to_string(),
                trust_proxy_header,
                header_read_timeout,
                body_read_timeout,
            },
            store: Arc::clone(&store),
            rate_limiter: Arc::clone(&rate_limiter),
            apns: Arc::clone(&apns),
        });

        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = serve_with_listener(listener, state, async move {
                let _ = rx.await;
            })
            .await;
        });

        let client = Client::builder(TokioExecutor::new()).build_http();

        Self {
            addr,
            apns,
            store,
            rate_limiter,
            client,
            _dir: dir,
            shutdown: Some(tx),
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    async fn send_req(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> (StatusCode, http::HeaderMap, Bytes) {
        let mut builder = Request::builder().method(method).uri(self.url(path));
        for &(k, v) in headers {
            builder = builder.header(k, v);
        }
        let req = builder.body(Full::new(body.into())).unwrap();
        let resp = self.client.request(req).await.unwrap();
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, resp_headers, bytes)
    }

    async fn register(&self, apns_token: &str, sandbox: bool) -> RegisterResp {
        let body = serde_json::json!({
            "apns_token": apns_token,
            "sandbox": sandbox,
        })
        .to_string();
        let (status, _, resp_bytes) = self
            .send_req(
                Method::POST,
                "/v1/register",
                &[("content-type", "application/json")],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&resp_bytes).unwrap()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

#[tokio::test]
async fn healthz_and_routing_errors() {
    let srv = TestServer::start(None).await;

    let (status, _, body) = srv.send_req(Method::GET, "/healthz", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"ok\n");

    let (status, _, _) = srv.send_req(Method::POST, "/healthz", &[], "").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    let (status, _, _) = srv.send_req(Method::GET, "/unknown", &[], "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn register_notify_fixed_payload_auth_and_delete_flow() {
    let srv = TestServer::start(None).await;
    let raw_apns_token = "DeAdBeEf".repeat(8); // uppercase mixed hex, 64 chars

    let reg = srv.register(&raw_apns_token, true).await;
    assert_eq!(reg.push_id.len(), 32);
    assert_eq!(reg.auth_token.len(), 64);
    assert_eq!(
        reg.push_url,
        format!("https://push.tycus.chat/v1/notify/{}", reg.push_id)
    );

    let auth_hdr = format!("Bearer {}", reg.auth_token);
    let notify_path = format!("/v1/notify/{}", reg.push_id);

    // Caller supplies a custom body — relay must ignore it and send fixed APNS_PAYLOAD.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            r#"{"alert":"spoofed attacker text"}"#,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let sent = srv.apns.take_sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].apns_token, raw_apns_token.to_ascii_lowercase());
    assert!(sent[0].sandbox);
    assert_eq!(sent[0].payload, APNS_PAYLOAD);

    // Wrong Bearer token -> 401 and no APNs call.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", "Bearer wrongtoken")],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(srv.apns.take_sent().is_empty());

    // Missing Bearer -> 401.
    let (status, _, _) = srv.send_req(Method::POST, &notify_path, &[], "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Missing / unknown push_id with valid Bearer -> 410 Gone.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &format!("/v1/notify/{}", "00".repeat(16)),
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::GONE);

    // DELETE with wrong Bearer -> 401; DELETE with valid Bearer -> 204.
    let delete_path = format!("/v1/register/{}", reg.push_id);
    let (status, _, _) = srv
        .send_req(
            Method::DELETE,
            &delete_path,
            &[("authorization", "Bearer wrongtoken")],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = srv
        .send_req(
            Method::DELETE,
            &delete_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Subsequent DELETE -> 404; subsequent notify -> 410 Gone.
    let (status, _, _) = srv
        .send_req(
            Method::DELETE,
            &delete_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn body_limits_and_register_validation() {
    let srv = TestServer::start(None).await;

    // Invalid APNs token -> 400.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            "/v1/register",
            &[("content-type", "application/json")],
            r#"{"apns_token":"not-hex"}"#,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Register body > 1024 bytes -> 413.
    let huge_reg = "x".repeat(1025);
    let (status, _, _) = srv
        .send_req(Method::POST, "/v1/register", &[], huge_reg)
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let reg = srv.register(&"11".repeat(32), false).await;
    let auth_hdr = format!("Bearer {}", reg.auth_token);
    let notify_path = format!("/v1/notify/{}", reg.push_id);

    // Notify body exactly 256 bytes -> allowed (204).
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            vec![b'a'; 256],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Notify body 257 bytes -> 413 Payload Too Large, APNs not invoked.
    srv.apns.take_sent();
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            vec![b'a'; 257],
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(srv.apns.take_sent().is_empty());

    // Chunked transfer-encoding without Content-Length exceeding 256 bytes -> 413.
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut raw_stream = tokio::net::TcpStream::connect(srv.addr).await.unwrap();
    let raw_req = format!(
        "POST {notify_path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: {auth_hdr}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n\
         101\r\n{}\r\n0\r\n\r\n",
        "b".repeat(257)
    );
    raw_stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut raw_resp = String::new();
    raw_stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.1 413 "),
        "expected 413 for chunked >256B body, got: {raw_resp}"
    );
    assert!(srv.apns.take_sent().is_empty());
}

#[tokio::test]
async fn apns_410_evicts_while_502_and_429_retain() {
    let srv = TestServer::start(None).await;
    let reg = srv.register(&"22".repeat(32), false).await;
    let auth_hdr = format!("Bearer {}", reg.auth_token);
    let notify_path = format!("/v1/notify/{}", reg.push_id);

    // Transient 502 retains row.
    srv.apns
        .push_outcome(ApnsOutcome::TransientError("APNs 503".into()));
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(srv.store.get(&reg.push_id).unwrap().is_some());

    // Upstream 429 retains row and propagates Retry-After.
    srv.apns.push_outcome(ApnsOutcome::RateLimited {
        retry_after: Some(15),
    });
    let (status, headers, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        headers
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("15")
    );
    assert!(srv.store.get(&reg.push_id).unwrap().is_some());

    // APNs Unregistered auto-evicts row and returns 410 Gone.
    srv.apns.push_outcome(ApnsOutcome::Unregistered);
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert!(srv.store.get(&reg.push_id).unwrap().is_none());

    // Subsequent notify returns 410 Gone directly without calling APNs again.
    srv.apns.take_sent();
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert!(srv.apns.take_sent().is_empty());
}

#[tokio::test]
async fn per_device_rate_limit_returns_429_with_retry_after() {
    let srv = TestServer::start(None).await;
    let reg = srv.register(&"33".repeat(32), false).await;
    let auth_hdr = format!("Bearer {}", reg.auth_token);
    let notify_path = format!("/v1/notify/{}", reg.push_id);

    // First real HTTP notify succeeds (consumes 1 of 20 per-device tokens);
    // drain any remaining per-device tokens directly in memory so the test
    // exercises the HTTP 429 path without depending on SQLite fsync speed.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let mut drained = 0usize;
    while srv.rate_limiter.check_notify_device(&reg.push_id).is_ok() {
        drained += 1;
        assert!(drained <= 25, "per-device bucket did not exhaust");
    }
    assert!(drained >= 19);

    // 21st immediate notify is rate-limited per device with Retry-After >= 1
    // (per-IP bucket still has 59 tokens left, proving per-device enforcement).
    let (status, headers, _) = srv
        .send_req(
            Method::POST,
            &notify_path,
            &[("authorization", &auth_hdr)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = headers
        .get(http::header::RETRY_AFTER)
        .expect("Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
}

#[tokio::test]
async fn reregister_replaces_prior_device_token() {
    let srv = TestServer::start(None).await;
    let apns_token = "44".repeat(32);

    let first = srv.register(&apns_token, false).await;
    let second = srv.register(&apns_token, false).await;
    assert_ne!(first.push_id, second.push_id);
    assert_eq!(srv.store.count().unwrap(), 1);

    // First push_id is now gone.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &format!("/v1/notify/{}", first.push_id),
            &[("authorization", &format!("Bearer {}", first.auth_token))],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::GONE);

    // Second push_id delivers cleanly.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            &format!("/v1/notify/{}", second.push_id),
            &[("authorization", &format!("Bearer {}", second.auth_token))],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn trust_proxy_header_isolates_per_ip_register_buckets() {
    let srv = TestServer::start(Some(HeaderName::from_static("x-real-ip"))).await;
    let body = serde_json::json!({ "apns_token": "55".repeat(32) }).to_string();

    // IP A exhausts burst 20 on /v1/register.
    for _ in 0..20 {
        let (status, _, _) = srv
            .send_req(
                Method::POST,
                "/v1/register",
                &[
                    ("content-type", "application/json"),
                    ("x-real-ip", "198.51.100.1"),
                ],
                body.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, _) = srv
        .send_req(
            Method::POST,
            "/v1/register",
            &[
                ("content-type", "application/json"),
                ("x-real-ip", "198.51.100.1"),
            ],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(http::header::RETRY_AFTER));

    // IP B still has its own fresh bucket.
    let (status, _, _) = srv
        .send_req(
            Method::POST,
            "/v1/register",
            &[
                ("content-type", "application/json"),
                ("x-real-ip", "198.51.100.2"),
            ],
            body,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn delete_endpoint_is_rate_limited_per_ip() {
    let srv = TestServer::start(None).await;
    let missing_path = format!("/v1/register/{}", "ab".repeat(16));

    // First real HTTP DELETE hits normal 404 handling (consumes 1 of 200 per-IP
    // tokens); drain any remaining loopback tokens in memory so the test
    // never races the 20 ms refill interval on slow CI runners.
    let (status, _, _) = srv
        .send_req(
            Method::DELETE,
            &missing_path,
            &[("authorization", "Bearer dummy")],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let mut drained = 0usize;
    while srv.rate_limiter.check_notify_ip(loopback).is_ok() {
        drained += 1;
        assert!(drained <= 220, "per-IP bucket did not exhaust");
    }
    assert!(drained >= 199);

    // Next immediate DELETE is rate-limited with 429 + Retry-After.
    let (status, headers, _) = srv
        .send_req(
            Method::DELETE,
            &missing_path,
            &[("authorization", "Bearer dummy")],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(http::header::RETRY_AFTER));
}

#[tokio::test]
async fn slowloris_stalled_headers_and_body_timeout() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let srv = TestServer::start_with_timeouts(
        None,
        Duration::from_millis(150),
        Duration::from_millis(150),
    )
    .await;

    // 1. Stalled connection sending partial bytes ("PRI ") without completing headers
    // must be closed by the server shortly after header_read_timeout.
    let mut idle_stream = tokio::net::TcpStream::connect(srv.addr).await.unwrap();
    idle_stream.write_all(b"PRI ").await.unwrap();
    let mut buf = Vec::new();
    let read_res = tokio::time::timeout(Duration::from_secs(2), idle_stream.read_to_end(&mut buf))
        .await
        .expect("server must close stalled-header connection within timeout");
    assert!(
        read_res.is_ok(),
        "stalled header connection should close cleanly"
    );

    // 2. Stalled HTTP body (declares Content-Length: 50, sends only 5 bytes) must
    // return 408 Request Timeout and close cleanly within body_read_timeout.
    let mut body_stream = tokio::net::TcpStream::connect(srv.addr).await.unwrap();
    let partial_req = format!(
        "POST /v1/notify/{} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer dummy\r\n\
         Content-Length: 50\r\n\r\n\
         hello",
        "cc".repeat(16)
    );
    body_stream.write_all(partial_req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        body_stream.read_to_string(&mut resp),
    )
    .await
    .expect("server must respond 408 and close stalled-body connection")
    .unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 408 "),
        "expected 408 Request Timeout for stalled body, got: {resp}"
    );
}
