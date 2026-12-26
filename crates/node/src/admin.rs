//! Delegated network administration over direct QUIC (`msg-admin/1`,
//! spec/enroll.md §7).
//!
//! Currently supports `CreateInvite` (`op = 0x01`, `version = 0x01`), allowing
//! a network admin (`MAY_ADD`) behind NAT to request a single-use standard-node
//! (`flags = 0`) invitation from its issuer (typically a headless home node).

use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use mesh_core::NodeId;

/// Operation code for `CreateInvite` (spec/enroll.md §7).
pub const OP_CREATE_INVITE: u8 = 0x01;
/// Wire format version 1 for `CreateInvite`.
pub const VERSION_1: u8 = 0x01;

const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;

/// Minimum allowed delegated invitation TTL (1 minute, spec/enroll.md §7).
pub const MIN_TTL_S: u32 = 60;
/// Maximum allowed delegated invitation TTL (7 days, spec/enroll.md §7).
pub const MAX_TTL_S: u32 = 604_800;
/// Maximum embedded offer length in UTF-8 bytes (spec/enroll.md §7).
pub const MAX_OFFER_BYTES: usize = 512;
/// Maximum concurrently usable open invitations allowed globally on the server
/// (spec/enroll.md §7).
pub const MAX_OPEN_INVITES: usize = 256;
/// Maximum concurrently usable open delegated invitations allowed per
/// requesting admin (prevents a single admin from starving others,
/// spec/enroll.md §7).
pub const MAX_OPEN_INVITES_PER_ADMIN: usize = 64;

/// Bound on a `CreateInvite` request frame on the wire.
pub const MAX_REQUEST_BYTES: usize = 2 + 4 + 2 + MAX_OFFER_BYTES;
/// Bound on a `msg-admin/1` reply frame on the wire.
pub const MAX_REPLY_BYTES: usize = 4096;
/// Bound on an error message returned in `AdminReply::Err`.
const MAX_ERR_MSG_BYTES: usize = 512;

/// Timeout for a single `msg-admin/1` request/reply stream exchange.
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// Protocol error codes returned by `msg-admin/1` (spec/enroll.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AdminErrorCode {
    NotAuthorized = 0x01,
    NoEnrollListener = 0x02,
    RateLimited = 0x03,
    Malformed = 0x04,
    Unsupported = 0x05,
}

impl AdminErrorCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::NotAuthorized),
            0x02 => Some(Self::NoEnrollListener),
            0x03 => Some(Self::RateLimited),
            0x04 => Some(Self::Malformed),
            0x05 => Some(Self::Unsupported),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NotAuthorized => "not authorized",
            Self::NoEnrollListener => "no enrollment listener",
            Self::RateLimited => "rate limited",
            Self::Malformed => "malformed request",
            Self::Unsupported => "unsupported operation",
        }
    }
}

/// Wire request for `CreateInvite` (`op = 0x01`, `version = 0x01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateInviteReq {
    pub ttl_s: u32,
    pub offer: Option<String>,
}

/// Validate `ttl_s` and `offer` against spec/enroll.md §7 bounds.
pub fn validate_create_invite(ttl_s: u32, offer: Option<&str>) -> Result<()> {
    ensure!(
        (MIN_TTL_S..=MAX_TTL_S).contains(&ttl_s),
        "invitation ttl_s must be between {MIN_TTL_S} and {MAX_TTL_S} seconds"
    );
    if let Some(o) = offer {
        ensure!(
            o.len() <= MAX_OFFER_BYTES,
            "embedded offer exceeds {MAX_OFFER_BYTES} bytes"
        );
    }
    Ok(())
}

impl CreateInviteReq {
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_create_invite(self.ttl_s, self.offer.as_deref())?;
        let offer_bytes = self.offer.as_deref().map_or(&[][..], str::as_bytes);
        let offer_len = u16::try_from(offer_bytes.len())?;
        let mut out = Vec::with_capacity(8 + offer_bytes.len());
        out.push(OP_CREATE_INVITE);
        out.push(VERSION_1);
        out.extend_from_slice(&self.ttl_s.to_be_bytes());
        out.extend_from_slice(&offer_len.to_be_bytes());
        out.extend_from_slice(offer_bytes);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, (AdminErrorCode, String)> {
        if bytes.len() < 2 {
            return Err((
                AdminErrorCode::Malformed,
                "request truncated before header".into(),
            ));
        }
        let (op, ver) = (bytes[0], bytes[1]);
        if op != OP_CREATE_INVITE || ver != VERSION_1 {
            return Err((
                AdminErrorCode::Unsupported,
                format!("unsupported admin op {op:#04x} version {ver:#04x}"),
            ));
        }
        if bytes.len() < 8 {
            return Err((
                AdminErrorCode::Malformed,
                "CreateInvite request truncated".into(),
            ));
        }
        let ttl_s = u32::from_be_bytes(bytes[2..6].try_into().expect("4 bytes"));
        let offer_len = usize::from(u16::from_be_bytes(bytes[6..8].try_into().expect("2 bytes")));
        if offer_len > MAX_OFFER_BYTES {
            return Err((
                AdminErrorCode::Malformed,
                format!("embedded offer exceeds {MAX_OFFER_BYTES} bytes"),
            ));
        }
        if bytes.len() != 8 + offer_len {
            return Err((
                AdminErrorCode::Malformed,
                format!(
                    "CreateInvite length mismatch: expected {}, got {}",
                    8 + offer_len,
                    bytes.len()
                ),
            ));
        }
        if !(MIN_TTL_S..=MAX_TTL_S).contains(&ttl_s) {
            return Err((
                AdminErrorCode::Malformed,
                format!("invitation ttl_s {ttl_s} out of range ({MIN_TTL_S}..={MAX_TTL_S})"),
            ));
        }
        let offer = if offer_len == 0 {
            None
        } else {
            let s = std::str::from_utf8(&bytes[8..]).map_err(|_| {
                (
                    AdminErrorCode::Malformed,
                    "embedded offer is not valid UTF-8".into(),
                )
            })?;
            Some(s.to_owned())
        };
        Ok(Self { ttl_s, offer })
    }
}

/// Wire reply for `CreateInvite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminReply {
    Token(String),
    Err {
        code: AdminErrorCode,
        message: String,
    },
}

impl AdminReply {
    pub fn err(code: AdminErrorCode, message: impl Into<String>) -> Self {
        Self::Err {
            code,
            message: message.into(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Token(token) => {
                let bytes = token.as_bytes();
                let len = u16::try_from(bytes.len())
                    .map_err(|_| anyhow!("encoded token exceeds u16 length"))?;
                ensure!(
                    3 + bytes.len() <= MAX_REPLY_BYTES,
                    "encoded token exceeds MAX_REPLY_BYTES"
                );
                let mut out = Vec::with_capacity(3 + bytes.len());
                out.push(STATUS_OK);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
                Ok(out)
            }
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
        ensure!(!bytes.is_empty(), "empty admin reply");
        match bytes[0] {
            STATUS_OK => {
                ensure!(bytes.len() >= 3, "truncated ok admin reply");
                let len = usize::from(u16::from_be_bytes(bytes[1..3].try_into().expect("2 bytes")));
                ensure!(bytes.len() == 3 + len, "admin reply token length mismatch");
                let token = std::str::from_utf8(&bytes[3..])
                    .map_err(|_| anyhow!("admin reply token is not valid UTF-8"))?;
                Ok(Self::Token(token.to_owned()))
            }
            STATUS_ERR => {
                ensure!(bytes.len() >= 4, "truncated error admin reply");
                let code = AdminErrorCode::from_u8(bytes[1])
                    .ok_or_else(|| anyhow!("unknown admin error code {:#04x}", bytes[1]))?;
                let len = usize::from(u16::from_be_bytes(bytes[2..4].try_into().expect("2 bytes")));
                ensure!(
                    bytes.len() == 4 + len,
                    "admin error message length mismatch"
                );
                let message = std::str::from_utf8(&bytes[4..])
                    .map_err(|_| anyhow!("admin error message is not valid UTF-8"))?;
                Ok(Self::Err {
                    code,
                    message: message.to_owned(),
                })
            }
            s => bail!("unknown admin reply status {s:#04x}"),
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

/// Client side: send one `CreateInvite` request over an already-admitted
/// `msg-admin/1` connection, enforce `STREAM_TIMEOUT` across the entire
/// exchange, and validate the returned `msg1:` token before accepting it.
pub async fn request_invite(
    conn: &quinn::Connection,
    expected_issuer: NodeId,
    ttl_s: u32,
    offer: Option<String>,
) -> Result<String> {
    let encoded = CreateInviteReq {
        ttl_s,
        offer: offer.clone(),
    }
    .encode()?;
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
        anyhow!("admin request timed out")
    })??;
    conn.close(0u32.into(), b"done");
    match AdminReply::decode(&body)? {
        AdminReply::Token(t) => {
            let decoded = crate::invite::Token::decode(&t)
                .map_err(|e| anyhow!("home node returned invalid invitation token: {e}"))?;
            ensure!(
                decoded.issuer_id() == expected_issuer.0,
                "home node returned invitation for a different issuer"
            );
            ensure!(
                decoded.flags == 0,
                "home node returned invitation with unexpected credential flags"
            );
            ensure!(
                decoded.offer == offer,
                "home node returned invitation with modified embedded offer"
            );
            Ok(t)
        }
        AdminReply::Err { code, message } => {
            if message.is_empty() {
                bail!("{}", code.label());
            } else {
                bail!("{message}");
            }
        }
    }
}

/// Server side: serve one `msg-admin/1` request on an already-admitted
/// connection, checking `admitted.may_add` before dispatching to `handle`.
pub async fn serve_connection<F, Fut>(
    conn: quinn::Connection,
    peer: NodeId,
    admitted: crate::quic::Admitted,
    handle: F,
) where
    F: FnOnce(NodeId, crate::quic::Admitted, CreateInviteReq) -> Fut + Send + 'static,
    Fut: Future<Output = AdminReply> + Send,
{
    let _ = tokio::time::timeout(STREAM_TIMEOUT, async move {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let body = recv.read_to_end(MAX_REQUEST_BYTES).await?;
        let reply = if !admitted.may_add {
            AdminReply::err(
                AdminErrorCode::NotAuthorized,
                "only a network admin may request an invitation",
            )
        } else {
            match CreateInviteReq::decode(&body) {
                Ok(req) => handle(peer, admitted, req).await,
                Err((code, msg)) => AdminReply::err(code, msg),
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_invite_req_round_trips() {
        let req = CreateInviteReq {
            ttl_s: 3600,
            offer: None,
        };
        let enc = req.encode().unwrap();
        assert_eq!(enc.len(), 8);
        assert_eq!(CreateInviteReq::decode(&enc).unwrap(), req);

        let with_offer = CreateInviteReq {
            ttl_s: 600,
            offer: Some("chat2:test-offer-payload".into()),
        };
        let enc = with_offer.encode().unwrap();
        assert_eq!(CreateInviteReq::decode(&enc).unwrap(), with_offer);

        let max_ttl = CreateInviteReq {
            ttl_s: MAX_TTL_S,
            offer: None,
        };
        assert_eq!(MAX_TTL_S, 604_800);
        assert_eq!(MAX_OPEN_INVITES_PER_ADMIN, 64);
        assert_eq!(MAX_OPEN_INVITES, 256);
        let enc = max_ttl.encode().unwrap();
        assert_eq!(CreateInviteReq::decode(&enc).unwrap(), max_ttl);
    }

    #[test]
    fn create_invite_req_rejects_bad_inputs() {
        // Too short
        assert_eq!(
            CreateInviteReq::decode(&[0x01]).unwrap_err().0,
            AdminErrorCode::Malformed
        );
        // Unsupported op/version
        assert_eq!(
            CreateInviteReq::decode(&[0x02, 0x01, 0, 0, 0, 60, 0, 0])
                .unwrap_err()
                .0,
            AdminErrorCode::Unsupported
        );
        assert_eq!(
            CreateInviteReq::decode(&[0x01, 0x02, 0, 0, 0, 60, 0, 0])
                .unwrap_err()
                .0,
            AdminErrorCode::Unsupported
        );
        // TTL below minimum and above maximum
        assert!(
            CreateInviteReq {
                ttl_s: MIN_TTL_S - 1,
                offer: None
            }
            .encode()
            .is_err()
        );
        assert!(
            CreateInviteReq {
                ttl_s: MAX_TTL_S + 1,
                offer: None
            }
            .encode()
            .is_err()
        );
        let mut raw = vec![OP_CREATE_INVITE, VERSION_1];
        raw.extend_from_slice(&59u32.to_be_bytes());
        raw.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            CreateInviteReq::decode(&raw).unwrap_err().0,
            AdminErrorCode::Malformed
        );
        let mut raw_too_high = vec![OP_CREATE_INVITE, VERSION_1];
        raw_too_high.extend_from_slice(&604_801u32.to_be_bytes());
        raw_too_high.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            CreateInviteReq::decode(&raw_too_high).unwrap_err().0,
            AdminErrorCode::Malformed
        );
        // Offer too long
        assert!(
            CreateInviteReq {
                ttl_s: 600,
                offer: Some("x".repeat(MAX_OFFER_BYTES + 1)),
            }
            .encode()
            .is_err()
        );
        // Non-UTF-8 offer
        let mut bad_utf8 = vec![OP_CREATE_INVITE, VERSION_1];
        bad_utf8.extend_from_slice(&600u32.to_be_bytes());
        bad_utf8.extend_from_slice(&2u16.to_be_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(
            CreateInviteReq::decode(&bad_utf8).unwrap_err().0,
            AdminErrorCode::Malformed
        );
        // Trailing bytes
        let mut trailing = CreateInviteReq {
            ttl_s: 600,
            offer: None,
        }
        .encode()
        .unwrap();
        trailing.push(0);
        assert_eq!(
            CreateInviteReq::decode(&trailing).unwrap_err().0,
            AdminErrorCode::Malformed
        );
    }

    #[test]
    fn admin_reply_round_trips() {
        let ok = AdminReply::Token("msg1:abc123".into());
        let enc = ok.encode().unwrap();
        assert_eq!(AdminReply::decode(&enc).unwrap(), ok);

        for code in [
            AdminErrorCode::NotAuthorized,
            AdminErrorCode::NoEnrollListener,
            AdminErrorCode::RateLimited,
            AdminErrorCode::Malformed,
            AdminErrorCode::Unsupported,
        ] {
            let err = AdminReply::err(code, "boom");
            let enc = err.encode().unwrap();
            assert_eq!(AdminReply::decode(&enc).unwrap(), err);
        }

        // Truncation and unknown status/code rejected
        assert!(AdminReply::decode(&[]).is_err());
        assert!(AdminReply::decode(&[0x09, 0, 0]).is_err());
        assert!(AdminReply::decode(&[STATUS_ERR, 0x99, 0, 0]).is_err());
    }
}
