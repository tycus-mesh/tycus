//! Hop protocol on one bidirectional QUIC stream per message:
//! the sender writes a request and finishes; the receiver answers
//! `Accepted` only after it has durably committed the message,
//! `Rejected` with a permanent [`Refusal`] code (this neighbor will never
//! take it), or `Busy` with a retryable [`Defer`] code (not taken now: the
//! sender keeps it and retries until it expires).
//! Stream completion alone means nothing.
//!
//! Codes travel as raw bytes: a code this build doesn't know is surfaced as
//! such (`refusal()`/`defer()` return `None`) so the sender can treat it as
//! a compatibility failure instead of guessing.

use anyhow::{Result, bail, ensure};
use mesh_core::{Defer, Refusal};

pub const MAX_MESSAGE: usize = 64 * 1024;

/// Request framing version this build speaks.
pub const REQ_V1: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopRequest {
    /// End-to-end message id (also inside the message; carried here so a
    /// reply can be matched without decoding).
    pub msg_id: [u8; 8],
    pub bytes: Vec<u8>,
}

/// A decoded incoming request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    Request(HopRequest),
    /// A request in a framing version this build doesn't implement: answer
    /// `Rejected(Unsupported)` so the sender knows, rather than dropping it.
    Unsupported {
        msg_id: [u8; 8],
        version: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HopReply {
    /// The receiver has taken durable responsibility for the message.
    Accepted { msg_id: [u8; 8] },
    /// Refused for good (a [`Refusal`] code).
    Rejected {
        msg_id: [u8; 8],
        code: u8,
        detail: String,
    },
    /// Not taken now (a [`Defer`] code); the sender keeps it and retries.
    Busy { msg_id: [u8; 8], code: u8 },
}

const REQ: u8 = 1;
const ACC: u8 = 2;
const REJ: u8 = 3;
const BUSY: u8 = 4;
const HEADER: usize = 14;

impl HopRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER + self.bytes.len());
        v.push(REQ);
        v.push(REQ_V1);
        v.extend_from_slice(&self.msg_id);
        v.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.bytes);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Incoming> {
        ensure!(b.len() >= 10 && b[0] == REQ, "not a hop request");
        let msg_id: [u8; 8] = b[2..10].try_into()?;
        if b[1] != REQ_V1 {
            return Ok(Incoming::Unsupported {
                msg_id,
                version: b[1],
            });
        }
        ensure!(b.len() >= HEADER, "short hop request");
        let len = u32::from_be_bytes(b[10..14].try_into()?) as usize;
        ensure!(
            len <= MAX_MESSAGE && b.len() == HEADER + len,
            "bad hop request length"
        );
        Ok(Incoming::Request(Self {
            msg_id,
            bytes: b[HEADER..].to_vec(),
        }))
    }
}

/// Largest encoded request.
pub const MAX_REQUEST: usize = MAX_MESSAGE + HEADER;

impl HopReply {
    pub fn rejected(msg_id: [u8; 8], r: Refusal, detail: impl Into<String>) -> Self {
        HopReply::Rejected {
            msg_id,
            code: r.code(),
            detail: detail.into(),
        }
    }

    pub fn busy(msg_id: [u8; 8], d: Defer) -> Self {
        HopReply::Busy {
            msg_id,
            code: d.code(),
        }
    }

    pub fn msg_id(&self) -> [u8; 8] {
        match self {
            HopReply::Accepted { msg_id }
            | HopReply::Rejected { msg_id, .. }
            | HopReply::Busy { msg_id, .. } => *msg_id,
        }
    }

    /// The refusal, if this is a `Rejected` with a code this build knows.
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            HopReply::Rejected { code, .. } => Refusal::from_code(*code),
            _ => None,
        }
    }

    /// The deferral, if this is a `Busy` with a code this build knows.
    pub fn defer(&self) -> Option<Defer> {
        match self {
            HopReply::Busy { code, .. } => Defer::from_code(*code),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            HopReply::Accepted { msg_id } => {
                let mut v = vec![ACC];
                v.extend_from_slice(msg_id);
                v
            }
            HopReply::Busy { msg_id, code } => {
                let mut v = vec![BUSY];
                v.extend_from_slice(msg_id);
                v.push(*code);
                v
            }
            HopReply::Rejected {
                msg_id,
                code,
                detail,
            } => {
                let mut v = vec![REJ];
                v.extend_from_slice(msg_id);
                v.push(*code);
                let r = detail.as_bytes();
                let r = &r[..r.len().min(MAX_DETAIL)];
                v.extend_from_slice(&(r.len() as u16).to_be_bytes());
                v.extend_from_slice(r);
                v
            }
        }
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() >= 9, "short hop reply");
        let msg_id = b[1..9].try_into()?;
        Ok(match b[0] {
            ACC => {
                ensure!(b.len() == 9, "trailing bytes in accept");
                HopReply::Accepted { msg_id }
            }
            BUSY => {
                ensure!(b.len() == 10, "bad busy length");
                HopReply::Busy { msg_id, code: b[9] }
            }
            REJ => {
                ensure!(b.len() >= 12, "short reject");
                let n = u16::from_be_bytes(b[10..12].try_into()?) as usize;
                ensure!(b.len() == 12 + n, "bad reject length");
                HopReply::Rejected {
                    msg_id,
                    code: b[9],
                    detail: String::from_utf8_lossy(&b[12..]).into_owned(),
                }
            }
            t => bail!("unknown hop reply {t}"),
        })
    }
}

/// Longest reject detail sent (replies are read with a small cap).
pub const MAX_DETAIL: usize = 32;

/// Largest encoded reply.
pub const MAX_REPLY: usize = 12 + MAX_DETAIL;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let r = HopRequest {
            msg_id: [7; 8],
            bytes: vec![1, 2, 3],
        };
        assert_eq!(
            HopRequest::decode(&r.encode()).unwrap(),
            Incoming::Request(r)
        );
        let mut replies = vec![HopReply::Accepted { msg_id: [1; 8] }];
        for x in Refusal::ALL {
            replies.push(HopReply::rejected([2; 8], x, x.name()));
        }
        for d in Defer::ALL {
            replies.push(HopReply::busy([3; 8], d));
        }
        for rep in replies {
            let back = HopReply::decode(&rep.encode()).unwrap();
            assert_eq!(back, rep);
            assert!(rep.encode().len() <= MAX_REPLY);
            match &back {
                HopReply::Rejected { .. } => assert!(back.refusal().is_some()),
                HopReply::Busy { .. } => assert!(back.defer().is_some()),
                HopReply::Accepted { .. } => {}
            }
        }
    }

    #[test]
    fn unknown_codes_stay_unknown() {
        let rej = HopReply::Rejected {
            msg_id: [1; 8],
            code: 250,
            detail: String::new(),
        };
        let back = HopReply::decode(&rej.encode()).unwrap();
        assert_eq!(back.refusal(), None, "not mistaken for Unsupported");
        let busy = HopReply::Busy {
            msg_id: [1; 8],
            code: 250,
        };
        assert_eq!(HopReply::decode(&busy.encode()).unwrap().defer(), None);
    }

    #[test]
    fn unknown_request_version_is_reported() {
        let mut b = HopRequest {
            msg_id: [9; 8],
            bytes: vec![1],
        }
        .encode();
        b[1] = 7;
        assert_eq!(
            HopRequest::decode(&b).unwrap(),
            Incoming::Unsupported {
                msg_id: [9; 8],
                version: 7
            }
        );
    }
}
