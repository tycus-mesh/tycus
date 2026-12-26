//! Authenticated push notification endpoint registration over direct QUIC
//! (`msg-push/1`) and pure-Rust outbound HTTPS wake-up dispatch.
//!
//! Devices register a relay HTTPS endpoint, bearer token, and subscribed
//! `GroupTag`s on their home server. When the home server logs a group message
//! or queues a unicast for a registered device, it sends an empty `POST`
//! wake-up alert to that relay endpoint with strict SSRF validation on both
//! the registration URL and every DNS-resolved IP address.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::{GroupTag, NodeId};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Operation code for `Register` (`msg-push/1`).
pub const OP_REGISTER: u8 = 0x01;
/// Operation code for `Unregister` (`msg-push/1`).
pub const OP_UNREGISTER: u8 = 0x02;
/// Wire format version 1 for `msg-push/1`.
pub const VERSION_1: u8 = 0x01;

const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;

/// Maximum UTF-8 byte length of a registered `push_url`.
pub const MAX_URL_BYTES: usize = 256;
/// Minimum ASCII byte length of `auth_token`.
pub const MIN_TOKEN_BYTES: usize = 16;
/// Maximum ASCII byte length of `auth_token`.
pub const MAX_TOKEN_BYTES: usize = 256;
/// Maximum number of `GroupTag`s registered per device.
pub const MAX_TAGS: usize = 512;

/// Bound on a `msg-push/1` request frame on the wire.
pub const MAX_REQUEST_BYTES: usize =
    2 + 2 + MAX_URL_BYTES + 2 + MAX_TOKEN_BYTES + 2 + MAX_TAGS * 16;
/// Bound on a `msg-push/1` reply frame on the wire.
pub const MAX_REPLY_BYTES: usize = 1024;
/// Bound on an error message returned in `PushReply::Err`.
const MAX_ERR_MSG_BYTES: usize = 512;

/// Timeout for a single `msg-push/1` request/reply stream exchange.
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// End-to-end timeout for an outbound HTTPS wake-up `POST` (DNS + TCP + TLS + HTTP).
pub const POST_TIMEOUT: Duration = Duration::from_secs(12);
/// Maximum bytes read when parsing the relay's HTTP status line.
const MAX_STATUS_LINE_BYTES: usize = 512;

/// Protocol error codes returned by `msg-push/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PushErrorCode {
    NotAuthorized = 0x01,
    Disabled = 0x02,
    RateLimited = 0x03,
    Malformed = 0x04,
    Unsupported = 0x05,
}

impl PushErrorCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::NotAuthorized),
            0x02 => Some(Self::Disabled),
            0x03 => Some(Self::RateLimited),
            0x04 => Some(Self::Malformed),
            0x05 => Some(Self::Unsupported),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NotAuthorized => "not authorized",
            Self::Disabled => "push notifications disabled",
            Self::RateLimited => "rate limited",
            Self::Malformed => "malformed request",
            Self::Unsupported => "unsupported operation",
        }
    }
}

/// Returns `true` only if `ip` is globally routable on the public Internet.
///
/// Rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local,
/// unspecified (`0.0.0.0/8`, `::`), documentation, benchmarking, broadcast,
/// multicast, reserved (`240.0.0.0/4`), IPv6 ULA (`fc00::/7`), IPv6
/// link-local (`fe80::/10`), NAT64/6to4/Teredo, and IPv4-mapped IPv6
/// addresses wrapping any non-public IPv4 range.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // 0.0.0.0/8 ("this network", RFC 1122)
        || ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254.0.0/16
        || ip.is_multicast() // 224.0.0.0/4
        || ip.is_broadcast() // 255.255.255.255
        || ip.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10 (RFC 6598)
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
        || (a == 198 && (18..=19).contains(&b)) // Benchmarking 198.18.0.0/15 (RFC 2544)
        || a >= 240) // Reserved / future use 240.0.0.0/4
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segs = ip.segments();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation 2001:db8::/32
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // Discard 100::/64
        || (segs[0] == 0x0064 && segs[1] == 0xff9b) // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0) // Deprecated IPv4-compatible ::/96
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0) // Benchmarking 2001:2::/48
        || segs[0] == 0x2002 // 6to4 (embeds arbitrary IPv4)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
    // Teredo
    {
        return false;
    }
    // Only global unicast (2000::/3) is publicly routable IPv6.
    (segs[0] & 0xe000) == 0x2000
}

/// Validated components of an HTTPS push relay URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPushUrl {
    pub host: String,
    pub is_ipv6_literal: bool,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedPushUrl {
    /// Format the HTTP/1.1 `Host` header value (`host` or `host:port`, bracketed for IPv6).
    pub fn host_header(&self) -> String {
        match (self.is_ipv6_literal, self.port) {
            (true, 443) => format!("[{}]", self.host),
            (true, p) => format!("[{}]:{p}", self.host),
            (false, 443) => self.host.clone(),
            (false, p) => format!("{}:{p}", self.host),
        }
    }
}

/// Strictly parse and validate a `push_url` against length, scheme, framing,
/// and SSRF constraints.
pub fn parse_and_validate_url(url: &str) -> Result<ParsedPushUrl> {
    ensure!(!url.is_empty(), "push_url must not be empty");
    ensure!(
        url.len() <= MAX_URL_BYTES,
        "push_url exceeds {MAX_URL_BYTES} bytes"
    );
    ensure!(
        url.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "push_url must contain only printable non-whitespace ASCII"
    );
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("push_url must use https:// scheme"))?;
    ensure!(!rest.contains('#'), "push_url must not contain a fragment");
    let slash = rest
        .find('/')
        .ok_or_else(|| anyhow!("push_url must include a non-empty path"))?;
    let authority = &rest[..slash];
    let path_and_query = &rest[slash..];
    ensure!(!authority.is_empty(), "push_url host is empty");
    ensure!(
        !authority.contains('@'),
        "push_url must not contain userinfo"
    );
    ensure!(
        !authority.contains('\\') && !authority.contains('?'),
        "push_url authority contains invalid character"
    );

    let (host, is_ipv6_literal, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("push_url has unclosed IPv6 bracket"))?;
        let ip_str = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = parse_optional_port(tail)?;
        let v6: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| anyhow!("push_url has invalid IPv6 literal"))?;
        ensure!(
            is_public_ip(IpAddr::V6(v6)),
            "push_url IP literal is not publicly routable"
        );
        (v6.to_string(), true, port)
    } else {
        let (host_str, port) = match authority.find(':') {
            Some(colon) => {
                let (h, p) = authority.split_at(colon);
                (h, parse_optional_port(p)?)
            }
            None => (authority, 443),
        };
        ensure!(!host_str.is_empty(), "push_url host is empty");
        if let Ok(v4) = host_str.parse::<Ipv4Addr>() {
            ensure!(
                is_public_ip(IpAddr::V4(v4)),
                "push_url IP literal is not publicly routable"
            );
            (v4.to_string(), false, port)
        } else {
            validate_public_hostname(host_str)?;
            (host_str.to_ascii_lowercase(), false, port)
        }
    };

    // Ensure rustls accepts the host for TLS SNI / certificate verification.
    ServerName::try_from(host.as_str()).map_err(|_| anyhow!("push_url host is not valid SNI"))?;

    Ok(ParsedPushUrl {
        host,
        is_ipv6_literal,
        port,
        path_and_query: path_and_query.to_owned(),
    })
}

fn parse_optional_port(tail: &str) -> Result<u16> {
    if tail.is_empty() {
        return Ok(443);
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or_else(|| anyhow!("push_url has invalid characters after host"))?;
    ensure!(
        !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()),
        "push_url port is invalid"
    );
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow!("push_url port out of range"))?;
    ensure!(port != 0, "push_url port must be non-zero");
    Ok(port)
}

fn validate_public_hostname(host: &str) -> Result<()> {
    ensure!(
        host.len() <= 253,
        "push_url hostname exceeds 253 characters"
    );
    ensure!(
        host.contains('.'),
        "push_url hostname must be a fully-qualified public domain"
    );
    let mut last_label = "";
    for label in host.split('.') {
        ensure!(
            (1..=63).contains(&label.len()),
            "push_url hostname has invalid label length"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "push_url hostname label cannot start or end with '-'"
        );
        ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "push_url hostname contains invalid character"
        );
        last_label = label;
    }
    // Require a valid public TLD: either all ASCII-alphabetic (len >= 2) or
    // Punycode (`xn--` prefix). Rejects numeric/octal/hex IPv4 forms such as
    // `0177.0.0.1`, `127.1`, and `0x7f.0x0.0x0.0x1`.
    let tld_lower = last_label.to_ascii_lowercase();
    let valid_tld = (tld_lower.len() >= 2 && tld_lower.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld_lower.len() > 4 && tld_lower.starts_with("xn--"));
    ensure!(valid_tld, "push_url hostname has invalid TLD");
    let lower = host.to_ascii_lowercase();
    for forbidden in [".localhost", ".local", ".internal", ".arpa", ".localdomain"] {
        ensure!(
            !lower.ends_with(forbidden),
            "push_url hostname uses non-public domain suffix"
        );
    }
    Ok(())
}

/// Validate a `push_url` string.
pub fn validate_url(url: &str) -> Result<()> {
    parse_and_validate_url(url).map(|_| ())
}

/// Validate a bearer `auth_token` (`16..=256` printable non-whitespace ASCII bytes).
pub fn validate_auth_token(token: &str) -> Result<()> {
    ensure!(
        (MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&token.len()),
        "auth_token must be between {MIN_TOKEN_BYTES} and {MAX_TOKEN_BYTES} bytes"
    );
    ensure!(
        token.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "auth_token must contain only printable non-whitespace ASCII"
    );
    Ok(())
}

/// Deduplicate `tags` (preserving first-seen order) and enforce [`MAX_TAGS`].
pub fn dedup_tags(tags: &[GroupTag]) -> Result<Vec<GroupTag>> {
    ensure!(
        tags.len() <= MAX_TAGS,
        "at most {MAX_TAGS} push group tags are allowed (got {})",
        tags.len()
    );
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(tags.len());
    for &t in tags {
        if seen.insert(t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// Wire request on `msg-push/1`.
#[derive(Clone, PartialEq, Eq)]
pub enum PushReq {
    Register {
        push_url: String,
        auth_token: String,
        tags: Vec<GroupTag>,
    },
    Unregister,
}

impl std::fmt::Debug for PushReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Register {
                push_url,
                auth_token,
                tags,
            } => f
                .debug_struct("Register")
                .field("push_url", push_url)
                .field(
                    "auth_token",
                    &format!("[REDACTED; {} bytes]", auth_token.len()),
                )
                .field("tags", &tags.len())
                .finish(),
            Self::Unregister => f.write_str("Unregister"),
        }
    }
}

impl PushReq {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Register {
                push_url,
                auth_token,
                tags,
            } => {
                validate_url(push_url)?;
                validate_auth_token(auth_token)?;
                ensure!(
                    tags.len() <= MAX_TAGS,
                    "at most {MAX_TAGS} push group tags are allowed (got {})",
                    tags.len()
                );
                Ok(())
            }
            Self::Unregister => Ok(()),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Register {
                push_url,
                auth_token,
                tags,
            } => {
                validate_url(push_url)?;
                validate_auth_token(auth_token)?;
                let tags = dedup_tags(tags)?;
                let url_b = push_url.as_bytes();
                let tok_b = auth_token.as_bytes();
                let url_len = u16::try_from(url_b.len())?;
                let tok_len = u16::try_from(tok_b.len())?;
                let tag_count = u16::try_from(tags.len())?;
                let mut out = Vec::with_capacity(8 + url_b.len() + tok_b.len() + tags.len() * 16);
                out.push(OP_REGISTER);
                out.push(VERSION_1);
                out.extend_from_slice(&url_len.to_be_bytes());
                out.extend_from_slice(url_b);
                out.extend_from_slice(&tok_len.to_be_bytes());
                out.extend_from_slice(tok_b);
                out.extend_from_slice(&tag_count.to_be_bytes());
                for t in tags {
                    out.extend_from_slice(&t.0);
                }
                Ok(out)
            }
            Self::Unregister => Ok(vec![OP_UNREGISTER, VERSION_1]),
        }
    }

    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, (PushErrorCode, String)> {
        if bytes.len() < 2 {
            return Err((
                PushErrorCode::Malformed,
                "request truncated before header".into(),
            ));
        }
        let (op, ver) = (bytes[0], bytes[1]);
        if ver != VERSION_1 {
            return Err((
                PushErrorCode::Unsupported,
                format!("unsupported push op {op:#04x} version {ver:#04x}"),
            ));
        }
        match op {
            OP_UNREGISTER => {
                if bytes.len() != 2 {
                    return Err((
                        PushErrorCode::Malformed,
                        format!(
                            "Unregister length mismatch: expected 2, got {}",
                            bytes.len()
                        ),
                    ));
                }
                Ok(Self::Unregister)
            }
            OP_REGISTER => {
                let mut pos = 2;
                let url_len = read_u16(bytes, &mut pos, "push_url length")?;
                if url_len > MAX_URL_BYTES {
                    return Err((
                        PushErrorCode::Malformed,
                        format!("push_url exceeds {MAX_URL_BYTES} bytes"),
                    ));
                }
                let url_bytes = read_slice(bytes, &mut pos, url_len, "push_url")?;
                let push_url = std::str::from_utf8(url_bytes)
                    .map_err(|_| {
                        (
                            PushErrorCode::Malformed,
                            "push_url is not valid UTF-8".into(),
                        )
                    })?
                    .to_owned();

                let tok_len = read_u16(bytes, &mut pos, "auth_token length")?;
                if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&tok_len) {
                    return Err((
                        PushErrorCode::Malformed,
                        format!(
                            "auth_token must be between {MIN_TOKEN_BYTES} and {MAX_TOKEN_BYTES} bytes"
                        ),
                    ));
                }
                let tok_bytes = read_slice(bytes, &mut pos, tok_len, "auth_token")?;
                let auth_token = std::str::from_utf8(tok_bytes)
                    .map_err(|_| {
                        (
                            PushErrorCode::Malformed,
                            "auth_token is not valid UTF-8".into(),
                        )
                    })?
                    .to_owned();

                let tag_count = read_u16(bytes, &mut pos, "tag count")?;
                if tag_count > MAX_TAGS {
                    return Err((
                        PushErrorCode::Malformed,
                        format!("tag count {tag_count} exceeds {MAX_TAGS}"),
                    ));
                }
                let tags_len = tag_count * 16;
                let tag_bytes = read_slice(bytes, &mut pos, tags_len, "tags")?;
                if pos != bytes.len() {
                    return Err((
                        PushErrorCode::Malformed,
                        format!(
                            "Register length mismatch: expected {pos}, got {}",
                            bytes.len()
                        ),
                    ));
                }
                let raw_tags: Vec<GroupTag> = tag_bytes
                    .chunks_exact(16)
                    .map(|c| GroupTag(c.try_into().expect("16 bytes")))
                    .collect();
                validate_url(&push_url)
                    .map_err(|e| (PushErrorCode::Malformed, format!("{e:#}")))?;
                validate_auth_token(&auth_token)
                    .map_err(|e| (PushErrorCode::Malformed, format!("{e:#}")))?;
                let tags = dedup_tags(&raw_tags)
                    .map_err(|e| (PushErrorCode::Malformed, format!("{e:#}")))?;
                Ok(Self::Register {
                    push_url,
                    auth_token,
                    tags,
                })
            }
            _ => Err((
                PushErrorCode::Unsupported,
                format!("unsupported push op {op:#04x} version {ver:#04x}"),
            )),
        }
    }
}

fn read_u16(
    bytes: &[u8],
    pos: &mut usize,
    field: &str,
) -> std::result::Result<usize, (PushErrorCode, String)> {
    let end = pos.saturating_add(2);
    if end > bytes.len() {
        return Err((
            PushErrorCode::Malformed,
            format!("Register truncated reading {field}"),
        ));
    }
    let val = u16::from_be_bytes(bytes[*pos..end].try_into().expect("2 bytes"));
    *pos = end;
    Ok(usize::from(val))
}

fn read_slice<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
    field: &str,
) -> std::result::Result<&'a [u8], (PushErrorCode, String)> {
    let end = pos.saturating_add(len);
    if end > bytes.len() {
        return Err((
            PushErrorCode::Malformed,
            format!("Register truncated reading {field}"),
        ));
    }
    let out = &bytes[*pos..end];
    *pos = end;
    Ok(out)
}

/// Wire reply on `msg-push/1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushReply {
    Ok,
    Err {
        code: PushErrorCode,
        message: String,
    },
}

impl PushReply {
    pub fn err(code: PushErrorCode, message: impl Into<String>) -> Self {
        Self::Err {
            code,
            message: message.into(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Ok => Ok(vec![STATUS_OK]),
            Self::Err { code, message } => {
                let msg = truncate_utf8(message, MAX_ERR_MSG_BYTES);
                let len = u16::try_from(msg.len()).expect("bounded error message");
                let mut out = Vec::with_capacity(4 + msg.len());
                out.push(STATUS_ERR);
                out.push(*code as u8);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(msg.as_bytes());
                Ok(out)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(!bytes.is_empty(), "empty push reply");
        match bytes[0] {
            STATUS_OK => {
                ensure!(bytes.len() == 1, "push ok reply length mismatch");
                Ok(Self::Ok)
            }
            STATUS_ERR => {
                ensure!(bytes.len() >= 4, "truncated error push reply");
                let code = PushErrorCode::from_u8(bytes[1])
                    .ok_or_else(|| anyhow!("unknown push error code {:#04x}", bytes[1]))?;
                let len = usize::from(u16::from_be_bytes(bytes[2..4].try_into().expect("2 bytes")));
                ensure!(bytes.len() == 4 + len, "push error message length mismatch");
                let message = std::str::from_utf8(&bytes[4..])
                    .map_err(|_| anyhow!("push error message is not valid UTF-8"))?;
                Ok(Self::Err {
                    code,
                    message: message.to_owned(),
                })
            }
            s => bail!("unknown push reply status {s:#04x}"),
        }
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Client side: send one `msg-push/1` request over an already-admitted
/// connection, enforcing [`STREAM_TIMEOUT`] across the entire exchange.
pub async fn send_request(conn: &quinn::Connection, req: &PushReq) -> Result<()> {
    let encoded = req.encode()?;
    let body = tokio::time::timeout(STREAM_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&encoded).await?;
        send.finish()?;
        let body = recv.read_to_end(MAX_REPLY_BYTES).await?;
        anyhow::Ok(body)
    })
    .await
    .map_err(|_| {
        conn.close(0u32.into(), b"timeout");
        anyhow!("push request timed out")
    })??;
    conn.close(0u32.into(), b"done");
    match PushReply::decode(&body)? {
        PushReply::Ok => Ok(()),
        PushReply::Err { code, message } => {
            if message.is_empty() {
                bail!("{}", code.label());
            } else {
                bail!("{message}");
            }
        }
    }
}

/// Server side: serve one `msg-push/1` request on an already-admitted
/// connection, decoding and validating the wire frame before dispatching to `handle`.
pub async fn serve_connection<F, Fut>(
    conn: quinn::Connection,
    peer: NodeId,
    admitted: crate::quic::Admitted,
    handle: F,
) where
    F: FnOnce(NodeId, crate::quic::Admitted, PushReq) -> Fut + Send + 'static,
    Fut: Future<Output = PushReply> + Send,
{
    let _ = tokio::time::timeout(STREAM_TIMEOUT, async move {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let body = recv.read_to_end(MAX_REQUEST_BYTES).await?;
        let reply = match PushReq::decode(&body) {
            Ok(req) => handle(peer, admitted, req).await,
            Err((code, msg)) => PushReply::err(code, msg),
        };
        let encoded = reply.encode()?;
        send.write_all(&encoded).await?;
        send.finish()?;
        let _ = send.stopped().await;
        conn.close(0u32.into(), b"done");
        anyhow::Ok(())
    })
    .await;
}

/// Shared TLS client configuration for outbound HTTPS wake-up POSTs using
/// `webpki-roots` and the `ring` crypto provider.
fn https_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CFG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("building rustls client config for push HTTPS")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    let _ = CFG.set(arc.clone());
    Ok(arc)
}

fn format_http_post_request(parsed: &ParsedPushUrl, auth_token: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            parsed.path_and_query,
            parsed.host_header(),
            auth_token
        )
        .into_bytes(),
    )
}

fn parse_http_status_line(buf: &[u8]) -> Result<u16> {
    let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let line = std::str::from_utf8(&buf[..line_end])
        .map_err(|_| anyhow!("push relay returned non-UTF-8 HTTP status line"))?
        .trim_end_matches('\r');
    let mut parts = line.split_ascii_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from push relay"))?;
    ensure!(
        proto == "HTTP/1.1" || proto == "HTTP/1.0",
        "unexpected HTTP protocol version {proto:?}"
    );
    let code_str = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code from push relay"))?;
    ensure!(
        code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()),
        "malformed HTTP status code {code_str:?}"
    );
    let code: u16 = code_str.parse()?;
    Ok(code)
}

/// Send an empty HTTPS `POST` wake-up alert to `url` with `Authorization: Bearer <auth_token>`.
///
/// Enforces SSRF validation on the URL AND on EVERY resolved DNS IP address
/// before connecting directly to a validated IP (preventing DNS rebinding),
/// all under [`POST_TIMEOUT`]. Never includes `auth_token` in returned errors.
pub async fn send_https_push(url: &str, auth_token: &str) -> Result<u16> {
    let parsed = parse_and_validate_url(url)?;
    validate_auth_token(auth_token)?;
    let tls_cfg = https_tls_config()?;
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| anyhow!("invalid TLS SNI for push host"))?;
    let req_bytes = format_http_post_request(&parsed, auth_token);

    tokio::time::timeout(POST_TIMEOUT, async move {
        let resolved: Vec<SocketAddr> =
            tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
                .await
                .context("DNS lookup for push relay failed")?
                .collect();
        ensure!(!resolved.is_empty(), "push relay DNS returned no addresses");
        for addr in &resolved {
            ensure!(
                is_public_ip(addr.ip()),
                "push relay resolved to non-public IP {}",
                addr.ip()
            );
        }

        let mut last_err = None;
        let mut stream = None;
        for addr in resolved {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = match stream {
            Some(s) => s,
            None => {
                return Err(anyhow!(
                    "TCP connect to push relay failed: {}",
                    last_err.map_or_else(|| "no addresses".into(), |e| e.to_string())
                ));
            }
        };

        let connector = TlsConnector::from(tls_cfg);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("TLS handshake with push relay failed")?;
        tls.write_all(&req_bytes)
            .await
            .context("writing push HTTP request failed")?;
        tls.flush()
            .await
            .context("flushing push HTTP request failed")?;

        let mut buf = [0u8; MAX_STATUS_LINE_BYTES];
        let mut filled = 0;
        while filled < buf.len() {
            let n = tls
                .read(&mut buf[filled..])
                .await
                .context("reading push HTTP response failed")?;
            if n == 0 {
                break;
            }
            filled += n;
            if buf[..filled].contains(&b'\n') {
                break;
            }
        }
        ensure!(filled > 0, "push relay closed connection without response");
        parse_http_status_line(&buf[..filled])
    })
    .await
    .map_err(|_| anyhow!("push HTTPS POST timed out after {POST_TIMEOUT:?}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_URL: &str = "https://push.example.com/v1/push/abc123";
    const GOOD_TOKEN: &str = "0123456789abcdef_secret_token";

    #[test]
    fn wire_register_and_unregister_round_trip() {
        let t1 = GroupTag([0x11; 16]);
        let t2 = GroupTag([0x22; 16]);
        let req = PushReq::Register {
            push_url: GOOD_URL.into(),
            auth_token: GOOD_TOKEN.into(),
            tags: vec![t1, t2, t1],
        };
        let enc = req.encode().unwrap();
        // Duplicates are deduplicated on encode.
        assert_eq!(
            PushReq::decode(&enc).unwrap(),
            PushReq::Register {
                push_url: GOOD_URL.into(),
                auth_token: GOOD_TOKEN.into(),
                tags: vec![t1, t2],
            }
        );

        let empty_tags = PushReq::Register {
            push_url: GOOD_URL.into(),
            auth_token: GOOD_TOKEN.into(),
            tags: vec![],
        };
        assert_eq!(
            PushReq::decode(&empty_tags.encode().unwrap()).unwrap(),
            empty_tags
        );

        let unreg = PushReq::Unregister;
        let enc = unreg.encode().unwrap();
        assert_eq!(enc, vec![OP_UNREGISTER, VERSION_1]);
        assert_eq!(PushReq::decode(&enc).unwrap(), PushReq::Unregister);
    }

    #[test]
    fn wire_decode_rejects_bad_frames() {
        // Too short
        assert_eq!(
            PushReq::decode(&[OP_REGISTER]).unwrap_err().0,
            PushErrorCode::Malformed
        );
        // Unsupported op / version
        assert_eq!(
            PushReq::decode(&[0x99, VERSION_1]).unwrap_err().0,
            PushErrorCode::Unsupported
        );
        assert_eq!(
            PushReq::decode(&[OP_REGISTER, 0x02]).unwrap_err().0,
            PushErrorCode::Unsupported
        );
        assert_eq!(
            PushReq::decode(&[OP_UNREGISTER, 0x02]).unwrap_err().0,
            PushErrorCode::Unsupported
        );
        // Trailing byte on Unregister
        assert_eq!(
            PushReq::decode(&[OP_UNREGISTER, VERSION_1, 0x00])
                .unwrap_err()
                .0,
            PushErrorCode::Malformed
        );
        // Trailing byte on Register
        let mut raw = PushReq::Register {
            push_url: GOOD_URL.into(),
            auth_token: GOOD_TOKEN.into(),
            tags: vec![GroupTag([0xaa; 16])],
        }
        .encode()
        .unwrap();
        raw.push(0x00);
        assert_eq!(
            PushReq::decode(&raw).unwrap_err().0,
            PushErrorCode::Malformed
        );

        // Oversized tag count (> MAX_TAGS)
        let too_many_tags = vec![GroupTag([0x01; 16]); MAX_TAGS + 1];
        assert!(
            PushReq::Register {
                push_url: GOOD_URL.into(),
                auth_token: GOOD_TOKEN.into(),
                tags: too_many_tags,
            }
            .encode()
            .is_err()
        );
        let mut raw_tags = vec![OP_REGISTER, VERSION_1];
        raw_tags.extend_from_slice(&(GOOD_URL.len() as u16).to_be_bytes());
        raw_tags.extend_from_slice(GOOD_URL.as_bytes());
        raw_tags.extend_from_slice(&(GOOD_TOKEN.len() as u16).to_be_bytes());
        raw_tags.extend_from_slice(GOOD_TOKEN.as_bytes());
        raw_tags.extend_from_slice(&((MAX_TAGS + 1) as u16).to_be_bytes());
        raw_tags.extend_from_slice(&vec![0u8; (MAX_TAGS + 1) * 16]);
        assert_eq!(
            PushReq::decode(&raw_tags).unwrap_err().0,
            PushErrorCode::Malformed
        );
    }

    #[test]
    fn push_reply_round_trips() {
        let enc = PushReply::Ok.encode().unwrap();
        assert_eq!(enc, vec![STATUS_OK]);
        assert_eq!(PushReply::decode(&enc).unwrap(), PushReply::Ok);

        for code in [
            PushErrorCode::NotAuthorized,
            PushErrorCode::Disabled,
            PushErrorCode::RateLimited,
            PushErrorCode::Malformed,
            PushErrorCode::Unsupported,
        ] {
            let err = PushReply::err(code, "failed");
            let enc = err.encode().unwrap();
            assert_eq!(PushReply::decode(&enc).unwrap(), err);
        }

        assert!(PushReply::decode(&[]).is_err());
        assert!(PushReply::decode(&[STATUS_OK, 0x00]).is_err());
        assert!(PushReply::decode(&[0x09, 0, 0]).is_err());
        assert!(PushReply::decode(&[STATUS_ERR, 0x99, 0, 0]).is_err());
    }

    #[test]
    fn ssrf_ip_classification() {
        let blocked = [
            // IPv4 non-public
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "100.64.0.1",      // CGNAT
            "100.127.255.254", // CGNAT upper bound
            "169.254.169.254", // Link-local / cloud metadata
            "192.0.0.1",       // IETF protocol
            "192.0.2.1",       // Documentation
            "198.51.100.1",    // Documentation
            "203.0.113.1",     // Documentation
            "198.18.0.1",      // Benchmarking
            "198.19.255.254",  // Benchmarking
            "224.0.0.1",       // Multicast
            "240.0.0.1",       // Reserved
            "255.255.255.255", // Broadcast
            // IPv6 non-public
            "::",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "64:ff9b::1.1.1.1",
            "2002:7f00:0001::1",
            "2001:0::1",
            "2001:2::1",
            // IPv4-mapped IPv6 of private/loopback/CGNAT/link-local
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                !is_public_ip(ip),
                "expected non-public IP to be rejected: {s}"
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_public_ip(ip), "expected public IP to be accepted: {s}");
        }
    }

    #[test]
    fn url_and_token_validation() {
        // Valid URLs
        let p = parse_and_validate_url("https://push.example.com/v1/push/abc?k=1").unwrap();
        assert_eq!(p.host, "push.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.host_header(), "push.example.com");
        assert_eq!(p.path_and_query, "/v1/push/abc?k=1");
        assert!(parse_and_validate_url("https://push.example.xn--p1ai/v1/push/abc").is_ok());

        let p2 = parse_and_validate_url("https://push.example.com:8443/up/xyz").unwrap();
        assert_eq!(p2.port, 8443);
        assert_eq!(p2.host_header(), "push.example.com:8443");

        let p3 = parse_and_validate_url("https://93.184.216.34/push").unwrap();
        assert_eq!(p3.host, "93.184.216.34");
        assert_eq!(p3.host_header(), "93.184.216.34");

        let p4 = parse_and_validate_url("https://[2606:4700:4700::1111]:8443/push").unwrap();
        assert_eq!(p4.host, "2606:4700:4700::1111");
        assert_eq!(p4.host_header(), "[2606:4700:4700::1111]:8443");

        // Rejected URLs
        let bad_urls = [
            "",
            "http://push.example.com/push",               // non-HTTPS
            "HTTPS://push.example.com/push",              // uppercase scheme
            "https://push.example.com",                   // missing path
            "https://user@push.example.com/push",         // userinfo
            "https://user:pass@push.example.com/push",    // userinfo
            "https://push.example.com/push\r\nX-Evil: 1", // CRLF injection
            "https://push.example.com/push\n",            // LF
            "https://push.example.com/push space",        // whitespace
            "https://push.example.com/push#frag",         // fragment
            "https://localhost/push",                     // single-label / loopback
            "https://foo.localhost/push",                 // .localhost
            "https://printer.local/push",                 // .local
            "https://meta.internal/push",                 // .internal
            "https://2130706433/push",                    // decimal IPv4
            "https://0177.0.0.1/push",                    // octal IPv4
            "https://0x7f.0x0.0x0.0x1/push",              // hex dotted IPv4
            "https://127.0.0.1/push",                     // loopback IPv4
            "https://10.0.0.1/push",                      // RFC1918
            "https://172.16.0.1/push",                    // RFC1918
            "https://192.168.1.1/push",                   // RFC1918
            "https://100.64.0.1/push",                    // CGNAT
            "https://169.254.169.254/latest/meta-data",   // link-local IMDS
            "https://[::1]/push",                         // IPv6 loopback
            "https://[fc00::1]/push",                     // IPv6 ULA
            "https://[fe80::1]/push",                     // IPv6 link-local
            "https://[::ffff:127.0.0.1]/push",            // IPv4-mapped loopback
            "https://[::ffff:10.0.0.1]/push",             // IPv4-mapped RFC1918
            "https://push.example.com:0/push",            // port 0
            "https://push.example.com:99999/push",        // port overflow
            "https://push..example.com/push",             // empty label
            "https://-bad.example.com/push",              // leading hyphen
        ];
        for u in bad_urls {
            assert!(
                validate_url(u).is_err(),
                "expected invalid push_url to be rejected: {u:?}"
            );
        }

        // URL length boundary
        let prefix = "https://push.example.com/";
        let exact = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
        assert_eq!(exact.len(), MAX_URL_BYTES);
        assert!(validate_url(&exact).is_ok());
        assert!(validate_url(&format!("{exact}a")).is_err());

        // Token validation
        assert!(validate_auth_token(&"a".repeat(MIN_TOKEN_BYTES)).is_ok());
        assert!(validate_auth_token(&"a".repeat(MAX_TOKEN_BYTES)).is_ok());
        assert!(validate_auth_token(&"a".repeat(MIN_TOKEN_BYTES - 1)).is_err());
        assert!(validate_auth_token(&"a".repeat(MAX_TOKEN_BYTES + 1)).is_err());
        assert!(validate_auth_token("0123456789abcdef\r\n").is_err());
        assert!(validate_auth_token("0123456789abcdef with space").is_err());
        assert!(validate_auth_token("0123456789abcdef\t").is_err());
        assert!(validate_auth_token("0123456789abcdefé").is_err());
    }

    #[test]
    fn http_formatting_and_status_parsing() {
        let parsed = parse_and_validate_url("https://push.example.com:8443/v1/push/id").unwrap();
        let req =
            String::from_utf8(format_http_post_request(&parsed, GOOD_TOKEN).to_vec()).unwrap();
        assert_eq!(
            req,
            format!(
                "POST /v1/push/id HTTP/1.1\r\nHost: push.example.com:8443\r\nAuthorization: Bearer {GOOD_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        );
        // Debug formatting on PushReq must never leak auth_token.
        let dbg = format!(
            "{:?}",
            PushReq::Register {
                push_url: GOOD_URL.into(),
                auth_token: GOOD_TOKEN.into(),
                tags: vec![GroupTag([0x11; 16])],
            }
        );
        assert!(
            !dbg.contains(GOOD_TOKEN),
            "PushReq Debug leaked token: {dbg}"
        );
        assert!(dbg.contains("REDACTED"), "expected REDACTED in {dbg}");
        assert_eq!(
            parse_http_status_line(b"HTTP/1.1 204 No Content\r\n").unwrap(),
            204
        );
        assert_eq!(
            parse_http_status_line(b"HTTP/1.1 200 OK\r\nDate: now\r\n").unwrap(),
            200
        );
        assert_eq!(
            parse_http_status_line(b"HTTP/1.0 410 Gone\r\n").unwrap(),
            410
        );
        assert_eq!(
            parse_http_status_line(b"HTTP/1.1 429 Too Many Requests\r\n").unwrap(),
            429
        );
        assert!(parse_http_status_line(b"").is_err());
        assert!(parse_http_status_line(b"HTTP/2 200\r\n").is_err());
        assert!(parse_http_status_line(b"HTTP/1.1 abc\r\n").is_err());
    }
}
