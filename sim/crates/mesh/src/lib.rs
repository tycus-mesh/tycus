//! Link-agnostic, multicast-aware, delay-tolerant network simulator.
//!
//! - The network layer ([`msg`], and the per-node state machine in
//!   `mesh-core`) deals in node identities, group routing tags, messages
//!   and delivery policy; [`world`] drives it over simulated media.
//! - Link adapters ([`link`]) encode those messages for LoRa, UDP or TCP.
//! - Payloads are opaque: MLS ciphertext rides through unchanged.

pub use mesh_core::{SendRefused, ids, msg};

pub use mesh_link as link;
pub mod topo;
pub mod world;

pub use ids::{GroupTag, MsgId, NodeId};
pub use world::{
    CapPolicy, Class, Config, Delivery, Forwarding, Metrics, SEC, SimConfig, SimMetrics, Time,
    Topology, World,
};
