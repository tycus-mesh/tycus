//! In-memory rate limiters with bounded memory hygiene.
//!
//! Enforces:
//! - Per-IP `/v1/register`: 60 req/hour, burst 20
//! - Per-IP `/v1/notify`: 50 req/sec, burst 200
//! - Per-device `/v1/notify/{push_id}`: 1 req/sec (3600 req/hour sustained), burst 20

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const REGISTER_IP_CAPACITY: f64 = 20.0;
const REGISTER_IP_REFILL_PER_SEC: f64 = 60.0 / 3600.0;

const NOTIFY_IP_CAPACITY: f64 = 200.0;
const NOTIFY_IP_REFILL_PER_SEC: f64 = 50.0;

const DEVICE_BURST_CAPACITY: f64 = 20.0;
const DEVICE_REFILL_PER_SEC: f64 = 1.0;

/// Entries idle longer than this are eligible for pruning.
const STALE_AFTER: Duration = Duration::from_secs(3600);
/// Minimum interval between opportunistic map sweeps.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// Hard caps on tracked keys so a flood of unique IPs cannot OOM the relay.
const DEFAULT_MAX_IP_BUCKETS: usize = 65_536;
const DEFAULT_MAX_DEVICE_BUCKETS: usize = 262_144;

/// Token bucket with continuous refill.
#[derive(Debug, Clone)]
struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last_refill: now,
            last_seen: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        if now > self.last_refill {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    /// Consume 1 token if available, otherwise return `Err(retry_after_secs)`.
    fn take(&mut self, now: Instant) -> Result<(), u64> {
        self.refill(now);
        self.last_seen = now;
        if self.tokens >= 1.0 {
            self.tokens = (self.tokens - 1.0).max(0.0);
            Ok(())
        } else {
            let missing = 1.0 - self.tokens;
            let wait_secs = (missing / self.refill_per_sec).ceil() as u64;
            Err(wait_secs.max(1))
        }
    }
}

struct LimiterState {
    register_by_ip: HashMap<IpAddr, TokenBucket>,
    notify_by_ip: HashMap<IpAddr, TokenBucket>,
    notify_by_device: HashMap<String, TokenBucket>,
    last_prune: Instant,
    max_ip_buckets: usize,
    max_device_buckets: usize,
}

/// Thread-safe rate limiter shared across all HTTP handlers.
pub struct RateLimiter {
    state: Mutex<LimiterState>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_caps(
            DEFAULT_MAX_IP_BUCKETS,
            DEFAULT_MAX_DEVICE_BUCKETS,
            Instant::now(),
        )
    }

    pub fn with_caps(max_ip_buckets: usize, max_device_buckets: usize, now: Instant) -> Self {
        Self {
            state: Mutex::new(LimiterState {
                register_by_ip: HashMap::new(),
                notify_by_ip: HashMap::new(),
                notify_by_device: HashMap::new(),
                last_prune: now,
                max_ip_buckets: max_ip_buckets.max(1),
                max_device_buckets: max_device_buckets.max(1),
            }),
        }
    }

    /// Check and consume a per-IP `/v1/register` token.
    pub fn check_register_ip(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_register_ip_at(ip, Instant::now())
    }

    /// Check and consume a per-IP `/v1/register` token at explicit timestamp `now`.
    pub fn check_register_ip_at(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut st = self.state.lock().expect("rate limiter mutex poisoned");
        maybe_prune(&mut st, now);
        let cap = st.max_ip_buckets;
        if !st.register_by_ip.contains_key(&ip) && st.register_by_ip.len() >= cap {
            evict_bucket_map(&mut st.register_by_ip, cap, now);
        }
        let bucket = st.register_by_ip.entry(ip).or_insert_with(|| {
            TokenBucket::new(REGISTER_IP_CAPACITY, REGISTER_IP_REFILL_PER_SEC, now)
        });
        bucket.take(now)
    }

    /// Check and consume a per-IP `/v1/notify` token.
    pub fn check_notify_ip(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_notify_ip_at(ip, Instant::now())
    }

    /// Check and consume a per-IP `/v1/notify` token at explicit timestamp `now`.
    pub fn check_notify_ip_at(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut st = self.state.lock().expect("rate limiter mutex poisoned");
        maybe_prune(&mut st, now);
        let cap = st.max_ip_buckets;
        if !st.notify_by_ip.contains_key(&ip) && st.notify_by_ip.len() >= cap {
            evict_bucket_map(&mut st.notify_by_ip, cap, now);
        }
        let bucket = st
            .notify_by_ip
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(NOTIFY_IP_CAPACITY, NOTIFY_IP_REFILL_PER_SEC, now));
        bucket.take(now)
    }

    /// Check and consume a per-device `/v1/notify/{push_id}` token.
    pub fn check_notify_device(&self, push_id: &str) -> Result<(), u64> {
        self.check_notify_device_at(push_id, Instant::now())
    }

    /// Check and consume a per-device `/v1/notify/{push_id}` token at explicit timestamp `now`.
    pub fn check_notify_device_at(&self, push_id: &str, now: Instant) -> Result<(), u64> {
        let mut st = self.state.lock().expect("rate limiter mutex poisoned");
        maybe_prune(&mut st, now);
        let cap = st.max_device_buckets;
        if !st.notify_by_device.contains_key(push_id) && st.notify_by_device.len() >= cap {
            evict_bucket_map(&mut st.notify_by_device, cap, now);
        }
        let bucket = st
            .notify_by_device
            .entry(push_id.to_string())
            .or_insert_with(|| TokenBucket::new(DEVICE_BURST_CAPACITY, DEVICE_REFILL_PER_SEC, now));
        bucket.take(now)
    }

    /// Remove any tracked per-device state (e.g. after deletion or APNs 410 eviction).
    pub fn remove_device(&self, push_id: &str) {
        let mut st = self.state.lock().expect("rate limiter mutex poisoned");
        st.notify_by_device.remove(push_id);
    }

    /// Explicitly prune stale buckets (also invoked periodically on traffic and by sweep task).
    pub fn prune_stale(&self, now: Instant) {
        let mut st = self.state.lock().expect("rate limiter mutex poisoned");
        prune_all(&mut st, now);
    }

    /// Return `(register_ip_len, notify_ip_len, notify_device_len)` for tests/diagnostics.
    pub fn bucket_counts(&self) -> (usize, usize, usize) {
        let st = self.state.lock().expect("rate limiter mutex poisoned");
        (
            st.register_by_ip.len(),
            st.notify_by_ip.len(),
            st.notify_by_device.len(),
        )
    }
}

fn maybe_prune(st: &mut LimiterState, now: Instant) {
    if now.saturating_duration_since(st.last_prune) >= PRUNE_INTERVAL {
        prune_all(st, now);
    }
}

fn prune_all(st: &mut LimiterState, now: Instant) {
    st.register_by_ip
        .retain(|_, b| now.saturating_duration_since(b.last_seen) < STALE_AFTER);
    st.notify_by_ip
        .retain(|_, b| now.saturating_duration_since(b.last_seen) < STALE_AFTER);
    st.notify_by_device
        .retain(|_, b| now.saturating_duration_since(b.last_seen) < STALE_AFTER);
    st.last_prune = now;
}

fn evict_bucket_map<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, TokenBucket>,
    cap: usize,
    now: Instant,
) {
    map.retain(|_, b| now.saturating_duration_since(b.last_seen) < STALE_AFTER);
    if map.len() < cap {
        return;
    }
    // Evict the oldest 10% (at least 1) to avoid O(N) churn on every subsequent insert.
    let target_evict = (cap / 10).max(1);
    let mut entries: Vec<(K, Instant)> =
        map.iter().map(|(k, b)| (k.clone(), b.last_seen)).collect();
    entries.sort_unstable_by_key(|(_, ts)| *ts);
    for (k, _) in entries.into_iter().take(target_evict) {
        map.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn device_burst_20_and_refill_1_per_s() {
        let t0 = Instant::now();
        let rl = RateLimiter::with_caps(100, 100, t0);
        let id = "device-a";

        for i in 0..20 {
            assert!(
                rl.check_notify_device_at(id, t0).is_ok(),
                "burst push #{i} should succeed"
            );
        }

        let err = rl.check_notify_device_at(id, t0).unwrap_err();
        assert_eq!(err, 1);

        // After 900ms still denied; after 1s allowed.
        assert!(
            rl.check_notify_device_at(id, t0 + Duration::from_millis(900))
                .is_err()
        );
        assert!(
            rl.check_notify_device_at(id, t0 + Duration::from_secs(1))
                .is_ok()
        );
    }

    #[test]
    fn device_sustains_3600_per_hour_at_1s_interval() {
        let t0 = Instant::now();
        let rl = RateLimiter::with_caps(100, 100, t0);
        let id = "device-sustained";

        // Drain initial burst to 0 tokens, then verify 3600 steady-state
        // notifications spaced 1s apart over one hour all succeed.
        for _ in 0..20 {
            assert!(rl.check_notify_device_at(id, t0).is_ok());
        }
        for i in 1..=3600 {
            let t = t0 + Duration::from_secs(i);
            assert!(
                rl.check_notify_device_at(id, t).is_ok(),
                "push #{i} should succeed"
            );
        }

        let t_end = t0 + Duration::from_secs(3600);
        assert_eq!(rl.check_notify_device_at(id, t_end).unwrap_err(), 1);
    }

    #[test]
    fn per_ip_register_and_notify_limits() {
        let t0 = Instant::now();
        let rl = RateLimiter::with_caps(100, 100, t0);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        // Register: burst 20, refill 60/hr (1 per 60s).
        for _ in 0..20 {
            assert!(rl.check_register_ip_at(ip, t0).is_ok());
        }
        let wait = rl.check_register_ip_at(ip, t0).unwrap_err();
        assert_eq!(wait, 60);
        assert!(
            rl.check_register_ip_at(ip, t0 + Duration::from_secs(60))
                .is_ok()
        );

        // Notify: burst 200, refill 50/s (1 per 20ms).
        for _ in 0..200 {
            assert!(rl.check_notify_ip_at(ip, t0).is_ok());
        }
        assert!(rl.check_notify_ip_at(ip, t0).is_err());
        assert!(
            rl.check_notify_ip_at(ip, t0 + Duration::from_millis(20))
                .is_ok()
        );
    }

    #[test]
    fn stale_pruning_and_hard_cap_bound_memory() {
        let t0 = Instant::now();
        let rl = RateLimiter::with_caps(20, 20, t0);

        // Flood 50 unique IPs: map size must stay bounded at <= 20.
        for i in 0..50u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert!(
                rl.check_notify_ip_at(ip, t0 + Duration::from_millis(u64::from(i)))
                    .is_ok()
            );
        }
        let (_, notify_ips, _) = rl.bucket_counts();
        assert!(notify_ips <= 20, "notify_ips={notify_ips} exceeded cap 20");

        // Also add a device bucket, then prune after STALE_AFTER.
        assert!(rl.check_notify_device_at("dev-1", t0).is_ok());
        rl.prune_stale(t0 + STALE_AFTER + Duration::from_secs(10));
        assert_eq!(rl.bucket_counts(), (0, 0, 0));
    }
}
