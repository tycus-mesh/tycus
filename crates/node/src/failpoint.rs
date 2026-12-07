//! Named crash points for crash-consistency tests. With the
//! `test-failpoints` feature, `NODE_CRASH_AT=<point>` or
//! `NODE_CRASH_AT=<point>:<kind>` aborts the process (no destructors, no
//! flushes) when execution reaches `<point>` (for a message of `<kind>`:
//! data, subscribe, prune, revoke...).
//!
//! `NODE_FAIL_AT=<point>[:<kind>]` instead makes [`fail_once`] return an
//! error, the first time execution reaches `<point>` only: an operation
//! that fails rather than the process aborting (a failed commit, which
//! the daemon then exits on, as it does on any failed commit).

/// Abort here if this is the configured crash point.
#[inline]
pub fn hit(point: &str) {
    hit_kind(point, "");
}

/// Abort here if this is the configured point, optionally for `kind` only.
#[inline]
pub fn hit_kind(point: &str, kind: &str) {
    #[cfg(feature = "test-failpoints")]
    if let Ok(want) = std::env::var("NODE_CRASH_AT") {
        let (p, k) = want.split_once(':').unwrap_or((want.as_str(), ""));
        if p == point && (k.is_empty() || k == kind) {
            eprintln!("failpoint {point} ({kind}): aborting");
            std::process::abort();
        }
    }
    let _ = (point, kind);
}

/// Fail here, once per process, if this is the configured failing point
/// (`NODE_FAIL_AT`), optionally for `kind` only. Without the
/// `test-failpoints` feature, never fails.
#[inline]
pub fn fail_once(point: &str, kind: &str) -> anyhow::Result<()> {
    #[cfg(feature = "test-failpoints")]
    if let Ok(want) = std::env::var("NODE_FAIL_AT") {
        use std::sync::atomic::{AtomicBool, Ordering};
        static FIRED: AtomicBool = AtomicBool::new(false);
        let (p, k) = want.split_once(':').unwrap_or((want.as_str(), ""));
        if p == point && (k.is_empty() || k == kind) && !FIRED.swap(true, Ordering::SeqCst) {
            eprintln!("failpoint {point} ({kind}): failing once");
            anyhow::bail!("failpoint {point} ({kind})");
        }
    }
    let _ = (point, kind);
    Ok(())
}

/// Whether the radio is muted (`test-failpoints`): `NODE_RADIO_MUTE=<path>`
/// is set and that file exists. A muted radio sends nothing and hears
/// nothing, as if out of everyone's range; removing the file unmutes it.
/// Muted frames still count in radio-link's counters: the link hands them
/// to the radio, which drops them. Without the feature,
/// never.
#[inline]
pub fn radio_muted() -> bool {
    #[cfg(feature = "test-failpoints")]
    if let Some(p) = std::env::var_os("NODE_RADIO_MUTE") {
        return std::path::Path::new(&p).exists();
    }
    false
}

/// Lower-case name of a network message kind.
pub fn kind_name(kind: mesh_core::msg::Kind) -> &'static str {
    use mesh_core::msg::Kind;
    match kind {
        Kind::Data => "data",
        Kind::Subscribe => "subscribe",
        Kind::Prune => "prune",
        Kind::Revoke => "revoke",
        Kind::Announce => "announce",
        Kind::SeqnoRequest => "seqno_request",
        Kind::NetRevoke => "netrevoke",
        Kind::LinkHello => "linkhello",
        Kind::Withdraw => "withdraw",
    }
}

/// Kind name of a serialized network message, for a failpoint ("" if
/// unknown). It decodes the message, so without the `test-failpoints`
/// feature, where no failpoint reads it, it is always "".
#[inline]
pub fn kind_of(bytes: &[u8]) -> &'static str {
    #[cfg(feature = "test-failpoints")]
    if let Some(kind) = mesh_core::msg::NetMessage::kind_of(bytes) {
        return kind_name(kind);
    }
    let _ = bytes;
    ""
}
