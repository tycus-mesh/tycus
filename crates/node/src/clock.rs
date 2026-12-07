//! The node clock: what the core's `Env::now`, the link scheduler, timers
//! and every message lifetime are measured on (spec/net.md, "Age").
//!
//! It is monotonic (the OS's monotonic clock, which wall-clock steps from
//! NTP never move) and it continues across restarts: it starts from the
//! checkpoint the last run committed (`node_meta.clock_s`, written with
//! the core's steps by `persist`). The checkpoint is the clock rounded
//! down to a multiple of [`CHECKPOINT`], so it changes, and its row is
//! rewritten, at most once per [`CHECKPOINT`] however busy the node is,
//! rather than with every step. The time the node was off, and the time
//! since the last checkpoint (under [`CHECKPOINT`] plus the time since
//! the last commit), are not counted: a message's age, and every deadline
//! stored on this clock, pause while the node is down. That is the rule
//! spec/net.md states for restarts: nothing is ever destroyed by a clock, and
//! the slack (`expiry_slack_s`, 300 s by default: more than
//! [`CHECKPOINT`]) covers the under-counted age for dedup. A node that
//! never stays up for a whole [`CHECKPOINT`] (a crash loop, a board that
//! browns out every few seconds) resumes from the same checkpoint each
//! time: its clock stands still, and nothing on it expires, until a run
//! lasts longer.
//!
//! On a first start the clock starts from the host's wall-clock reading:
//! the origin is arbitrary (only differences mean anything), and this one
//! keeps the stored values readable next to log timestamps.
//!
//! One clock per process: the daemon starts it once, after opening its
//! store and before anything reads it.

use std::sync::RwLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use mesh_core::Time;

static CLOCK: RwLock<Option<(Instant, Time)>> = RwLock::new(None);

/// The granularity of the persisted checkpoint (µs): ten seconds. A
/// restart under-counts up to this much more than the time since the last
/// commit, and runs shorter than this don't move the clock; the default
/// `expiry_slack_s` must stay larger. On a router taking about a second per
/// message, the node row is then rewritten for every tenth message or so,
/// not for nearly every one.
pub const CHECKPOINT: Time = 10 * mesh_core::SEC;

/// Wall-clock time (unix µs).
pub fn wall_us() -> Time {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as Time
}

/// Start the clock from `checkpoint` (the last committed reading), or from
/// the wall clock on a first start (`None`). Fails if it already runs.
pub fn start(checkpoint: Option<Time>) -> Result<()> {
    let mut g = CLOCK.write().expect("clock lock");
    if g.is_some() {
        return Err(anyhow!("the node clock was already started"));
    }
    let base = checkpoint.unwrap_or_else(wall_us);
    *g = Some((Instant::now(), base));
    Ok(())
}

/// Clear the node clock after a daemon has completely shut down (its runtime
/// and all tasks have exited) so another node can start in the same process.
pub(crate) fn reset() {
    *CLOCK.write().expect("clock lock") = None;
}

/// The node clock (µs). Panics if it was never started: reading it before
/// the checkpoint is loaded would put stored deadlines on another clock.
pub fn now_us() -> Time {
    let (at, base) = CLOCK
        .read()
        .expect("clock lock")
        .expect("node clock not started");
    base.saturating_add(at.elapsed().as_micros() as Time)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dedup slack covers the age a restart under-counts, which the
    /// checkpoint's granularity bounds.
    #[test]
    fn the_default_slack_covers_the_checkpoint_granularity() {
        let slack = mesh_core::config::Config::default().expiry_slack_s;
        assert!(((CHECKPOINT / mesh_core::SEC) as f64) < slack, "{slack}");
    }
}
