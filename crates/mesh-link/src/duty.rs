//! Sliding-window transmit duty-cycle budget, shared by `radio-link` and the
//! simulator.
//!
//! Regulatory bands (such as EU868 at 1% per hour) cap the total transmit time
//! inside any sliding window of length `window` to `frac * window`. A budget
//! with `frac >= 1.0` or `window == 0` is unlimited and does no work.

use std::collections::VecDeque;

use crate::Time;

/// Sliding-window transmit airtime budget.
#[derive(Clone, Debug)]
pub struct DutyBudget {
    window: Time,
    budget: Time,
    /// `(start, duration)` of transmissions recorded inside the window.
    log: VecDeque<(Time, Time)>,
}

impl DutyBudget {
    /// A budget allowing at most `frac` of any sliding `window` (µs) on air.
    /// `frac >= 1.0` or `window == 0` is unlimited.
    pub fn new(frac: f64, window: Time) -> Self {
        let budget = if window == 0 || (frac.is_finite() && frac >= 1.0) {
            window
        } else if !frac.is_finite() || frac <= 0.0 {
            0
        } else {
            (frac * window as f64) as Time
        };
        Self {
            window,
            budget,
            log: VecDeque::new(),
        }
    }

    /// Airtime available to NACKs and repeat acknowledgements. A constrained
    /// radio reserves three quarters of its window for new traffic and receipts.
    pub fn retry_allowance(&self) -> Self {
        if self.enabled() {
            Self {
                window: self.window,
                budget: self.budget / 4,
                log: VecDeque::new(),
            }
        } else {
            Self::unlimited()
        }
    }

    /// An unrestricted budget.
    pub fn unlimited() -> Self {
        Self::new(1.0, 0)
    }

    /// Whether transmissions are paced by a duty-cycle limit.
    pub fn enabled(&self) -> bool {
        self.window > 0 && self.budget < self.window
    }

    /// Drop recorded transmissions that have fully left the window ending at
    /// `now`.
    pub fn prune(&mut self, now: Time) {
        let cutoff = now.saturating_sub(self.window);
        while self
            .log
            .front()
            .is_some_and(|&(s, d)| s.saturating_add(d) <= cutoff)
        {
            self.log.pop_front();
        }
    }

    /// Clear all recorded transmissions (e.g., on a simulated node restart).
    pub fn clear(&mut self) {
        self.log.clear();
    }

    /// Record a transmission starting at `start` lasting `dur` µs.
    pub fn record(&mut self, start: Time, dur: Time) {
        if !self.enabled() || dur == 0 {
            return;
        }
        self.prune(start);
        self.log.push_back((start, dur));
    }

    /// Airtime already used inside the sliding window ending at `end`.
    pub fn used_in(&self, end: Time) -> Time {
        let start = end.saturating_sub(self.window);
        self.log
            .iter()
            .map(|&(s, d)| s.saturating_add(d).min(end).saturating_sub(s.max(start)))
            .sum()
    }

    /// If transmitting for `dur` µs starting at `now` would exceed the budget,
    /// return the earliest time at which it fits; otherwise `None`.
    pub fn wait_until(&self, now: Time, dur: Time) -> Option<Time> {
        if !self.enabled() || dur == 0 {
            return None;
        }
        let used = self.used_in(now.saturating_add(dur));
        if used.saturating_add(dur) <= self.budget {
            return None;
        }
        // Exact earliest time for non-overlapping transmissions (the normal
        // half-duplex radio case): advance the window start until `excess`
        // microseconds of recorded airtime have slid out.
        let mut excess = used.saturating_add(dur).saturating_sub(self.budget);
        let end0 = now.saturating_add(dur);
        let mut cursor = end0.saturating_sub(self.window);
        for &(s, d) in &self.log {
            let e = s.saturating_add(d);
            if e <= cursor {
                continue;
            }
            let lo = s.max(cursor);
            let hi = e.min(end0);
            let rem = hi.saturating_sub(lo);
            if excess <= rem {
                let need_start = lo.saturating_add(excess);
                let t = need_start
                    .saturating_add(self.window)
                    .saturating_sub(dur)
                    .max(now.saturating_add(1));
                if self.used_in(t.saturating_add(dur)).saturating_add(dur) <= self.budget {
                    return Some(t);
                }
                break;
            }
            excess -= rem;
            cursor = e;
        }
        // General fallback (e.g., if overlapping intervals were recorded).
        let mut candidates: Vec<Time> = self
            .log
            .iter()
            .map(|&(s, d)| s.saturating_add(d).saturating_add(self.window))
            .filter(|&t| t > now)
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        candidates
            .into_iter()
            .find(|&t| self.used_in(t.saturating_add(dur)).saturating_add(dur) <= self.budget)
            .or_else(|| Some(now.saturating_add(self.window)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Time = 1_000_000;

    #[test]
    fn unlimited_budget_never_waits_or_grows() {
        let mut d = DutyBudget::unlimited();
        assert!(!d.enabled());
        d.record(0, 10 * SEC);
        assert_eq!(d.wait_until(10 * SEC, 10 * SEC), None);
        assert!(d.log.is_empty());

        let mut full = DutyBudget::new(1.0, 3600 * SEC);
        assert!(!full.enabled());
        full.record(0, 100 * SEC);
        assert_eq!(full.wait_until(100 * SEC, 100 * SEC), None);
    }

    #[test]
    fn sliding_window_enforces_budget_and_releases_after_expiry() {
        // 1% of 1000 s = 10 s budget.
        let mut d = DutyBudget::new(0.01, 1000 * SEC);
        assert!(d.enabled());

        // Send two 4 s frames: 8 s used, fits within 10 s.
        assert_eq!(d.wait_until(0, 4 * SEC), None);
        d.record(0, 4 * SEC);
        assert_eq!(d.wait_until(10 * SEC, 4 * SEC), None);
        d.record(10 * SEC, 4 * SEC);

        // A 3 s frame at t = 20 s would need 11 s > 10 s (excess = 1 s).
        // 1 s of the first frame [0, 4 s] leaves the window [t+3-1000, t+3]
        // at t + 3 - 1000 = 1 s => t = 998 s.
        let wait = d.wait_until(20 * SEC, 3 * SEC).expect("must wait");
        assert_eq!(wait, 998 * SEC);
        assert!(d.wait_until(wait - 1, 3 * SEC).is_some());
        assert_eq!(d.wait_until(wait, 3 * SEC), None);
        d.record(wait, 3 * SEC);

        // First frame [0, 4 s] still overlaps at wait = 998 s; pruned once past 1004 s.
        assert_eq!(d.log.len(), 3);
        d.prune(1004 * SEC);
        assert_eq!(d.log.len(), 2);
    }

    #[test]
    fn non_finite_duty_fails_closed() {
        let nan = DutyBudget::new(f64::NAN, 1000 * SEC);
        assert!(nan.enabled());
        assert!(nan.wait_until(0, SEC).is_some());
        let inf = DutyBudget::new(f64::INFINITY, 1000 * SEC);
        assert!(inf.enabled());
        assert!(inf.wait_until(0, SEC).is_some());
    }
}
