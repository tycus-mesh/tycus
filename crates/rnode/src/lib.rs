//! Driver for RNode LoRa radios (RNode_Firmware in host-controlled mode).
//!
//! - [`kiss`]: KISS framing, sans-IO.
//! - [`protocol`]: the RNode host protocol (typed commands and events, radio
//!   settings, signal reports attached to packets), sans-IO.
//! - [`device`]: an RNode over a byte stream: a serial port (feature
//!   `serial`, on by default) or one the application carries.
//! - [`pipe`]: an in-memory byte stream, for the latter and for tests.
//!
//! The radio carries opaque packets of up to [`protocol::MTU`] bytes. What
//! goes in them (link framing, fragmentation, repair) is the caller's.

pub mod device;
pub mod kiss;
pub mod pipe;
pub mod protocol;

pub use device::{Configured, DeviceInfo, Receiver, Rnode, Transmitter};
pub use pipe::{PipeReader, PipeWriter, input_pipe, pipe};
pub use protocol::{Incoming, MTU, Packet, RadioConfig};
