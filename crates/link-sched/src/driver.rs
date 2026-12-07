//! What every driver of the core and the scheduler maps the same way: the
//! scheduler's view of a message the core encoded ([`request`]), and how a
//! refused admission looks to the core ([`tx_refusal`]). The daemon and the
//! simulator both use these, so they schedule the same message alike.
//!
//! The scheduler itself never decodes a message: this is the driver's side
//! of [`Request`], decoding the bytes once to describe them.

use mesh_core::msg::{
    Crypto, Dest, Kind as MsgKind, NetMessage, Revocation as MsgRevocation, restamp,
};
use mesh_core::node::SYNC;
use mesh_core::{GroupTag, NodeId, Time, TxRefusal, msg_key};

use crate::{Admission, Kind, Request, Revocation, Stream};

/// A message the core asked to transmit that can't be described to the
/// scheduler (the core encodes only well-formed messages).
#[derive(Debug, thiserror::Error)]
pub enum BadMessage {
    #[error("outgoing message: {0}")]
    Message(String),
    #[error("outgoing revocation: {0}")]
    Revocation(String),
}

/// How the scheduler sees `m`: its kind (class, coalescing) and the stream
/// whose order is kept.
///
/// The core sends each kind only to its destinations (spec/net.md, "Kinds"):
/// data to a group or a node, joins, prunes and revocations to a group,
/// hop-local control to the neighbors.
pub fn classify(m: &NetMessage) -> Result<(Kind, Stream), BadMessage> {
    let kind = match m.kind {
        MsgKind::Data => Kind::Data,
        MsgKind::Subscribe => Kind::Join,
        MsgKind::Prune => Kind::Prune,
        // An empty sync request carries no record (the codec takes one
        // only with the sync priority): no rights.
        MsgKind::Revoke if m.payload.is_empty() => Kind::Revocation(Revocation {
            subject: NodeId([0; 16]),
            rights: 0,
            version: 0,
            sync: true,
        }),
        MsgKind::Revoke => {
            let r = MsgRevocation::decode(&m.payload)
                .map_err(|e| BadMessage::Revocation(e.to_string()))?;
            Kind::Revocation(Revocation {
                subject: r.subject,
                rights: r.rights,
                version: r.version,
                sync: m.priority == SYNC,
            })
        }
        // Dispatched in the control class (after group revocations).
        // Never refused for room (only joins and prunes have a cap), as
        // security traffic must not be. (An announce never goes through
        // the scheduler: spec/net.md, Routing, Carriage.)
        MsgKind::Announce
        | MsgKind::SeqnoRequest
        | MsgKind::NetRevoke
        | MsgKind::LinkHello
        | MsgKind::Withdraw => Kind::Control,
    };
    let stream = match m.dest {
        Dest::Group(t) => Stream::Group(t),
        Dest::Node(n) => Stream::Node(n),
        Dest::Neighbors => Stream::Local,
    };
    Ok((kind, stream))
}

/// The scheduler's request for `bytes` (a message the core encoded, its
/// age current at `now`) to `peer`. `crypto` names the
/// message's dedup identity ([`msg_key`]), with `origination` the node id
/// of the network's origination key; the entry expires when the
/// message does on this node ([`NetMessage::expires_at`]).
pub fn request<P>(
    peer: P,
    crypto: &dyn Crypto,
    origination: Option<NodeId>,
    bytes: Vec<u8>,
    now: Time,
) -> Result<Request<P>, BadMessage> {
    request_hydrated(peer, crypto, origination, bytes, None, now)
}

/// Like [`request`], hydrating `(src, tag)` for a `net` v5 `CompactRef`
/// message (whose `src` and `dest` are omitted on the wire) before computing
/// `msg_key` and `Stream::Group(tag)`.
pub fn request_hydrated<P>(
    peer: P,
    crypto: &dyn Crypto,
    origination: Option<NodeId>,
    bytes: Vec<u8>,
    compact: Option<(NodeId, GroupTag)>,
    now: Time,
) -> Result<Request<P>, BadMessage> {
    let mut m =
        NetMessage::decode(&bytes, crypto).map_err(|e| BadMessage::Message(e.to_string()))?;
    if let Some((src, tag)) = compact {
        m.src = src;
        m.dest = Dest::Group(tag);
    }
    let (kind, stream) = classify(&m)?;
    Ok(Request {
        peer,
        key: msg_key(crypto, origination, &m),
        bytes,
        kind,
        stream,
        expires: m.expires_at(now),
    })
}

/// `bytes` taken out of the scheduler (a [`crate::Transmit`] about to
/// leave, a [`crate::Outcome`] for the core) with their age as it is at
/// `now`, for an entry expiring at `expires`: the time they waited in
/// the queue counts (spec/net.md, "Age and lifetime"). Every driver calls this
/// on bytes it takes out; the scheduler itself never rewrites them.
pub fn aged(bytes: &[u8], expires: Time, now: Time) -> Result<Vec<u8>, BadMessage> {
    let mut b = bytes.to_vec();
    restamp(&mut b, expires, now).map_err(|e| BadMessage::Message(e.to_string()))?;
    Ok(b)
}

/// How a scheduler's answer to an admission looks to the core: `None` if
/// it took the message (queued, or already queued, accepted or rejected
/// for good by that peer: nothing more to send).
pub fn tx_refusal(a: Admission) -> Option<TxRefusal> {
    match a {
        Admission::Queued(_)
        | Admission::Duplicate(_)
        | Admission::AlreadyAccepted(_)
        | Admission::AlreadyRejected(_) => None,
        Admission::Refused(_) => Some(TxRefusal::Full),
        Admission::TooLarge => Some(TxRefusal::TooLarge),
    }
}
