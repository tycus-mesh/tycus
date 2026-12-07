//! What a node decided about a message a neighbor handed it.
//!
//! The decision is authoritative: drivers turn it into their hop reply, and
//! metrics are counted from it. Nothing about it is inferred from counters.

/// The receiver's decision on one incoming message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressOutcome {
    /// Taken: the receiver is now responsible for it.
    Accepted,
    /// Already had it (same contents): nothing to do, the sender is done.
    Duplicate,
    /// Refused for good: this message will never be taken from this
    /// neighbor. The sender must not offer it again.
    Rejected(Refusal),
    /// Not taken *now*. Nothing was committed; the sender keeps the message
    /// and retries until it expires.
    Deferred(Defer),
}

impl IngressOutcome {
    /// Whether the receiver keeps the step's state changes.
    pub fn commits(self) -> bool {
        matches!(self, IngressOutcome::Accepted | IngressOutcome::Duplicate)
    }
}

/// Permanent refusals. Codes are wire-stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Refusal {
    /// Undecodable, or the source signature doesn't verify.
    Malformed = 1,
    /// Not allowed: missing or invalid capability, a hop-local message not
    /// from the neighbor, an endpoint sending a router's join.
    Unauthorized = 2,
    /// The publisher's capability has been revoked.
    Revoked = 3,
    /// Its age has reached its lifetime (judged from the message alone,
    /// never from the receiver's clock).
    Expired = 4,
    /// Claims a lifetime beyond the protocol's bound.
    LifetimeTooLong = 5,
    /// A different message already holds this (source, id).
    Conflict = 6,
    /// Exceeded its hop limit.
    HopLimit = 7,
    /// Would add a revoked subject beyond the per-group bound.
    RevocationLimit = 8,
    TooLarge = 9,
    /// A message addressed to a node whose kind doesn't travel by unicast
    /// (only data does).
    NotUnicast = 10,
    /// A request version or type the receiver doesn't implement.
    Unsupported = 11,
    /// The message names a capability by reference and the receiver doesn't
    /// hold it. Recoverable: resend with the full capability.
    UnknownCapRef = 12,
}

impl Refusal {
    pub const ALL: [Refusal; 12] = [
        Refusal::Malformed,
        Refusal::Unauthorized,
        Refusal::Revoked,
        Refusal::Expired,
        Refusal::LifetimeTooLong,
        Refusal::Conflict,
        Refusal::HopLimit,
        Refusal::RevocationLimit,
        Refusal::TooLarge,
        Refusal::NotUnicast,
        Refusal::Unsupported,
        Refusal::UnknownCapRef,
    ];

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == c)
    }

    pub fn name(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Unauthorized => "unauthorized",
            Refusal::Revoked => "revoked",
            Refusal::Expired => "expired",
            Refusal::LifetimeTooLong => "lifetime_too_long",
            Refusal::Conflict => "conflict",
            Refusal::HopLimit => "hop_limit",
            Refusal::RevocationLimit => "revocation_limit",
            Refusal::TooLarge => "too_large",
            Refusal::NotUnicast => "not_unicast",
            Refusal::Unsupported => "unsupported",
            Refusal::UnknownCapRef => "unknown_cap_ref",
        }
    }
}

/// Retryable conditions. Codes are wire-stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Defer {
    /// No tree for the group here yet (or any more): it may be rejoining.
    /// A branch that really left is closed by its prune or expiry at the
    /// sender, not by this answer.
    NotOnTree = 1,
    /// Tree-state capacity (trees, branches per neighbor) is full.
    StateFull = 2,
    /// No usable next hop for a unicast message right now.
    NoRoute = 3,
    /// The next hop's queue is over quota.
    NextHopFull = 4,
    /// The receiver's application inbox is full.
    InboxFull = 5,
    /// Over a per-neighbor rate (bootstrap unicast).
    RateLimited = 6,
    /// Over the per-neighbor control-traffic budget.
    ControlBudget = 7,
    /// The receiver is low on storage for what taking it would write: it
    /// keeps a reserve so that a commit never meets a full disk.
    StorageLow = 9,
}

impl Defer {
    pub const ALL: [Defer; 8] = [
        Defer::NotOnTree,
        Defer::StateFull,
        Defer::NoRoute,
        Defer::NextHopFull,
        Defer::InboxFull,
        Defer::RateLimited,
        Defer::ControlBudget,
        Defer::StorageLow,
    ];

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.code() == c)
    }

    pub fn name(self) -> &'static str {
        match self {
            Defer::NotOnTree => "not_on_tree",
            Defer::StateFull => "state_full",
            Defer::NoRoute => "no_route",
            Defer::NextHopFull => "next_hop_full",
            Defer::InboxFull => "inbox_full",
            Defer::RateLimited => "rate_limited",
            Defer::ControlBudget => "control_budget",
            Defer::StorageLow => "storage_low",
        }
    }

    /// Waiting on tree state (rejoin, capacity) or on storage, rather than
    /// a queue: worth a longer backoff.
    pub fn slow(self) -> bool {
        matches!(
            self,
            Defer::NotOnTree | Defer::StateFull | Defer::StorageLow
        )
    }
}

/// A local send the core refused before recording anything (no id used,
/// nothing seen, retained or sent): the application may try again later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendRefused(pub Defer);

impl std::fmt::Display for SendRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "send refused: {}", self.0.name())
    }
}

impl std::error::Error for SendRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_roundtrip_and_are_distinct() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::from_code(r.code()), Some(r));
        }
        for d in Defer::ALL {
            assert_eq!(Defer::from_code(d.code()), Some(d));
        }
        assert_eq!(Refusal::from_code(0), None);
        assert_eq!(Refusal::from_code(200), None);
        assert_eq!(Defer::from_code(200), None);
    }
}
