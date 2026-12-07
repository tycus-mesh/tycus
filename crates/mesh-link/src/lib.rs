//! Sans-IO link layer of the mesh, shared by the simulator and real link
//! drivers.
//!
//! - [`frame`]: the frame format (data fragments, ACK, NACK), per-link
//!   codecs and bounded reassembly.
//! - [`auth`]: the authentication tag that follows every frame.
//! - [`pairkey`]: the pair key two nodes use to derive message-specific hop reply keys.
//! - [`trickle`]: the Trickle timer that paces LinkHello broadcasts.
//! - [`arq`]: hop reliability on datagram links: one transfer in flight,
//!   per-receiver completion, slotted feedback with NACK suppression, and
//!   union repair.
//! - [`ident`]: stable link identity (interface, peer, link) and the
//!   per-interface neighbor table.
//! - [`duty`]: sliding-window transmit duty-cycle budget.
//!
//! Nothing here reads a clock, a random source or a device. The driver
//! passes the time in, supplies its link's [`arq::Timing`], and carries
//! out what each call returns.

pub mod arq;
pub mod auth;
pub mod duty;
pub mod frame;
pub mod ident;
pub mod pairkey;
pub mod trickle;

pub use duty::DutyBudget;
pub use frame::*;
pub use ident::*;

/// Link-local address of an interface on one medium (the same type as
/// `mesh_core::Addr`).
pub type Addr = u16;

/// Microseconds (the same type as `mesh_core::Time`).
pub type Time = u64;
