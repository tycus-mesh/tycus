//! The Trickle timer that paces a datagram interface's LinkHello
//! broadcasts (`spec/net.md`, LinkHello, "When it is sent"; RFC 6206 with
//! no suppression).
//!
//! The interval runs from `imin`, doubling at each end up to `imax`. In
//! each interval the hello is due once, at a point drawn uniformly in its
//! second half. A [`Trickle::reset`] starts a new interval at `imin`,
//! unless the current one already is one.
//!
//! Sans-IO, like the rest of this crate: the caller passes the time and a
//! random source (`rand(n)`: uniform in `0..n`).

use crate::Time;

#[derive(Clone, Debug)]
pub struct Trickle {
    imin: Time,
    imax: Time,
    /// The current interval: its start and length, and when its hello is
    /// due (`None`: already given).
    start: Time,
    len: Time,
    due: Option<Time>,
}

impl Trickle {
    /// A timer starting its first interval at `now` (the interface
    /// started). `imin` must be positive and at most `imax`.
    pub fn new(imin: Time, imax: Time, now: Time, rand: impl FnOnce(Time) -> Time) -> Self {
        assert!(0 < imin && imin <= imax, "Trickle needs 0 < imin <= imax");
        let mut t = Self {
            imin,
            imax,
            start: now,
            len: imin,
            due: None,
        };
        t.begin(now, imin, rand);
        t
    }

    fn begin(&mut self, start: Time, len: Time, rand: impl FnOnce(Time) -> Time) {
        self.start = start;
        self.len = len;
        let half = len / 2;
        self.due = Some(
            start
                .saturating_add(half)
                .saturating_add(rand(len.saturating_sub(half).max(1))),
        );
    }

    /// Start a new interval at `imin` from `now`, unless the current
    /// interval already is one at `imin`.
    pub fn reset(&mut self, now: Time, rand: impl FnOnce(Time) -> Time) {
        if self.len != self.imin {
            self.begin(now, self.imin, rand);
        }
    }

    /// Bring the current interval's hello forward to a point drawn in
    /// `[now, now + window)`, if it hasn't been given and that is sooner
    /// (spec/net.md, LinkHello, "Soon after a reset 1"). It only
    /// moves: still one hello per interval.
    pub fn hasten(&mut self, now: Time, window: Time, rand: impl FnOnce(Time) -> Time) {
        if let Some(d) = self.due {
            self.due = Some(d.min(now.saturating_add(rand(window.max(1)))));
        }
    }

    /// Whether a hello is due at `now`, moving on through the intervals
    /// that ended. Each interval's hello is due once: call again only after
    /// sending it. A hello whose interval ended unsent (the caller didn't
    /// poll in time) is given at once, not skipped.
    pub fn poll(&mut self, now: Time, mut rand: impl FnMut(Time) -> Time) -> bool {
        loop {
            if let Some(d) = self.due
                && now >= d
            {
                self.due = None;
                return true;
            }
            let end = self.start.saturating_add(self.len);
            if now < end || end == self.start {
                return false;
            }
            let len = self.len.saturating_mul(2).min(self.imax);
            self.begin(end, len, &mut rand);
        }
    }

    /// When [`Trickle::poll`] next has something to do.
    pub fn next(&self) -> Time {
        self.due.unwrap_or(self.start.saturating_add(self.len))
    }

    /// The current interval's length.
    pub fn interval(&self) -> Time {
        self.len
    }

    /// The longest interval length (`Imax`).
    pub fn imax(&self) -> Time {
        self.imax
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hello times of `t` up to `until`, polling at every next().
    fn hellos(t: &mut Trickle, until: Time) -> Vec<Time> {
        let mut out = Vec::new();
        loop {
            let at = t.next();
            if at > until {
                return out;
            }
            if t.poll(at, |n| n / 3) {
                out.push(at);
            }
        }
    }

    #[test]
    fn one_hello_per_interval_in_its_second_half_doubling_to_imax() {
        let mut t = Trickle::new(100, 800, 0, |n| n / 3);
        let got = hellos(&mut t, 3000);
        // Intervals [0,100) [100,300) [300,700) [700,1500) [1500,2300) ...
        assert_eq!(got, vec![66, 233, 566, 1233, 2033, 2833]);
        assert_eq!(t.interval(), 800);
    }

    #[test]
    fn reset_starts_again_at_imin_unless_already_there() {
        let mut t = Trickle::new(100, 800, 0, |_| 0);
        hellos(&mut t, 1000);
        assert_eq!(t.interval(), 800);
        t.reset(1000, |_| 0);
        assert_eq!(t.interval(), 100);
        assert_eq!(t.next(), 1050);
        // Already at Imin: a second reset moves nothing.
        t.reset(1020, |_| 0);
        assert_eq!(t.next(), 1050);
    }

    #[test]
    fn hasten_moves_a_pending_hello_sooner_and_adds_none() {
        let mut t = Trickle::new(100, 800, 0, |_| 0);
        // Due at 50; brought forward to 10 + 5.
        t.hasten(10, 20, |_| 5);
        assert_eq!(t.next(), 15);
        // Never later: a draw past the due time leaves it.
        t.hasten(12, 20, |_| 19);
        assert_eq!(t.next(), 15);
        assert!(t.poll(15, |_| 0));
        // Given: nothing to hasten until the next interval.
        t.hasten(20, 20, |_| 0);
        assert!(!t.poll(25, |_| 0));
        assert_eq!(t.next(), 100);
        // The next interval [100, 300) keeps its own draw.
        assert!(!t.poll(100, |_| 0));
        assert_eq!(t.next(), 200);
    }

    #[test]
    fn a_late_poll_still_gives_the_interval_its_hello() {
        let mut t = Trickle::new(100, 800, 0, |_| 0);
        assert!(t.poll(150, |_| 0), "the first interval's hello, late");
        assert!(!t.poll(150, |_| 0));
        assert!(t.poll(200, |_| 0), "the second's, at its midpoint");
    }
}
