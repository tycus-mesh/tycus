//! Sans-IO network layer of the mesh: the per-node state machine for
//! dedup, unicast routes, group trees and subscriptions, the replay
//! buffer, expiry and capability checks.
//!
//! - [`NetNode`] holds one node's network-layer state. Its methods are the
//!   entry points a driver calls (a message arrived, a hop failed, a
//!   neighbor was heard, a timer fired).
//! - Every effect (transmitting, scheduling a timer, delivering a message,
//!   reading the clock or the random source) goes through [`Env`], which
//!   the driver implements: the discrete-event simulator in `mesh`, or a
//!   real node over its own links.
//! - Neighbor state (tree branches, obligations, capabilities sent) is
//!   keyed by the neighbor's node id. Link handles (`usize`)
//!   and addresses on them ([`Addr`]) are the driver's: a [`Path`] is only
//!   where to transmit, chosen per neighbor by cost
//!   ([`NetNode::path_to`]). What a driver has queued for a neighbor is
//!   the neighbor's and names no link: the driver sends it over the path
//!   the neighbor has when it goes out ([`NetNode::paths_in_order`]), so
//!   a path change moves nothing.

pub mod addr;
pub mod change;
pub mod config;
pub mod cred;
pub mod ids;
pub mod msg;
pub mod node;
pub mod outcome;
pub mod retain;
pub mod route;

/// A neighbor's address on one link.
pub type Addr = u16;

/// Where a neighbor is reached: a link (the driver's handle) and the
/// neighbor's address on it.
pub type Path = (usize, Addr);

pub use addr::Host;
pub use change::{Change, RowKey, Rows};
pub use config::{CLASSES, CapPolicy, Class, Config, Forwarding, Metrics, SEC, Time, us};
pub use ids::{GroupTag, MsgId, MsgKey, NodeId};
pub use node::{
    Bound, BranchCap, BranchFailed, BranchFailure, Datagram, Env, NetNode, PathState, Seen, Sub,
    Timer, Tree, TxRefusal, msg_id, msg_key, net_revocation_digest, seen_digest,
};
pub use outcome::{Defer, IngressOutcome, Refusal, SendRefused};
pub use retain::{Branch, Cause, Obligation, Owed, Release, Retained, Retention};
pub use route::{AnnounceOut, Route, RouteChange, RouteTable, SeqnoAsk, Why};

/// Serde for 64-byte arrays (signatures): serde derives only cover up to 32.
#[cfg(feature = "serde")]
pub(crate) mod bytes64 {
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v = <Vec<u8>>::deserialize(d)?;
        v.try_into()
            .map_err(|_| D::Error::custom("expected 64 bytes"))
    }
}
