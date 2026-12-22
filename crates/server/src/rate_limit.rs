//! Per-client sharded GCRA rate limits for the HTTPS edge.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use parking_lot::{Mutex, RwLock};

/// Default sustained per-client limit for routes and non-auth edge traffic.
pub const DEFAULT_GENERAL_RPM: u32 = 500;
/// Default per-client burst for routes and non-auth edge traffic.
pub const DEFAULT_GENERAL_BURST: u32 = 220;
/// Upper bound on custom per-route requests per minute.
pub const MAX_ROUTE_RPM: u32 = 1_000_000;
/// Upper bound on custom per-route burst size.
pub const MAX_ROUTE_BURST: u32 = 100_000;

// Cap map size so unbounded client IPs cannot grow RAM forever.
const SHARDS: usize = 64;
const SHARD_MAX_ENTRIES: usize = 1_024; // 64 * 1_024 = 65_536 total cap
const MAX_LIMITER_IDLE_SECS: u64 = 900;
/// Minimum interval between capacity-triggered expiry sweeps per shard.
const CLEANUP_COOLDOWN_SECS: u64 = 30;
/// Batch eviction size per shard so floods amortize O(N) scans across inserts.
const EVICT_BATCH_SIZE: usize = 32;
const NANOS_PER_MINUTE: u64 = 60_000_000_000;

/// Process-local monotonic origin for GCRA nanosecond timestamps (~584 years in `u64`).
static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Per-process random seed so attackers cannot precompute colliding keys for one shard.
static SHARD_SEED: LazyLock<u64> = LazyLock::new(rand::random);

/// Monotonic seconds offset above zero so initial entries are strictly > 0 and the
/// first capacity-triggered expiry sweep is never blocked by `last_cleanup_secs == 0`.
const MONOTONIC_SECS_OFFSET: u64 = 3_600;

fn now_monotonic_secs() -> u64 {
    MONOTONIC_SECS_OFFSET + EPOCH.elapsed().as_secs()
}

/// Zero-allocation rate-limit key: an IPv4 address whole, an IPv6 `/64` prefix,
/// or `Unknown` when the peer address is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKey {
    V4(Ipv4Addr),
    V6Prefix(u64),
    Unknown,
}

impl ClientKey {
    fn shard_index(self) -> usize {
        let seed = *SHARD_SEED;
        let key = match self {
            Self::V4(v4) => u64::from(u32::from(v4)),
            Self::V6Prefix(prefix) => prefix,
            Self::Unknown => 0,
        };
        (((key ^ seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - SHARDS.trailing_zeros()))
            as usize)
            & (SHARDS - 1)
    }
}

impl std::fmt::Display for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::V4(v4) => write!(f, "{v4}"),
            Self::V6Prefix(prefix) => write!(f, "{}/64", Ipv6Addr::from(u128::from(prefix) << 64)),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

struct Entry {
    /// GCRA Theoretical Arrival Time (ns since `EPOCH`).
    tat_ns: AtomicU64,
    last_seen_secs: AtomicU64,
}

/// Cache-line aligned shard so concurrent worker threads on different IPs never false-share.
#[repr(align(64))]
struct Shard {
    clients: RwLock<HashMap<ClientKey, Entry>>,
    last_cleanup_secs: AtomicU64,
}

impl Shard {
    fn new() -> Self {
        Self {
            clients: RwLock::new(HashMap::new()),
            last_cleanup_secs: AtomicU64::new(0),
        }
    }
}

/// One per-key GCRA budget: `per_minute` sustained, `burst` spendable at once.
pub struct RateTier {
    interval_ns: u64,
    burst_ns: u64,
    shards: [Shard; SHARDS],
}

impl RateTier {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        let interval_ns = (NANOS_PER_MINUTE / u64::from(per_minute.max(1))).max(1);
        let burst_ns = interval_ns.saturating_mul(u64::from(burst.max(1)));
        Self {
            interval_ns,
            burst_ns,
            shards: std::array::from_fn(|_| Shard::new()),
        }
    }

    /// Spend one request from `key`'s budget; `false` when it is exhausted.
    pub fn check(&self, key: ClientKey) -> bool {
        let elapsed = EPOCH.elapsed();
        let now_secs = MONOTONIC_SECS_OFFSET + elapsed.as_secs();
        let now_ns = elapsed.as_nanos() as u64;
        let shard = &self.shards[key.shard_index()];
        {
            let clients = shard.clients.read();
            if let Some(entry) = clients.get(&key) {
                entry.last_seen_secs.store(now_secs, Ordering::Relaxed);
                return self.try_consume(entry, now_ns);
            }
        }

        let mut clients = shard.clients.write();
        if let Some(entry) = clients.get(&key) {
            entry.last_seen_secs.store(now_secs, Ordering::Relaxed);
            return self.try_consume(entry, now_ns);
        }
        self.make_room_locked(&mut clients, &shard.last_cleanup_secs, now_secs, now_ns);
        let entry = clients.entry(key).or_insert_with(|| Entry {
            tat_ns: AtomicU64::new(0),
            last_seen_secs: AtomicU64::new(now_secs),
        });
        self.try_consume(entry, now_ns)
    }

    #[inline]
    fn try_consume(&self, entry: &Entry, now_ns: u64) -> bool {
        entry
            .tat_ns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |tat| {
                let next_tat = tat.max(now_ns).saturating_add(self.interval_ns);
                (next_tat.saturating_sub(now_ns) <= self.burst_ns).then_some(next_tat)
            })
            .is_ok()
    }

    fn make_room_locked(
        &self,
        clients: &mut HashMap<ClientKey, Entry>,
        last_cleanup_secs: &AtomicU64,
        now: u64,
        now_ns: u64,
    ) {
        if clients.len() < SHARD_MAX_ENTRIES {
            return;
        }
        let prev = last_cleanup_secs.load(Ordering::Relaxed);
        if now.saturating_sub(prev) >= CLEANUP_COOLDOWN_SECS {
            last_cleanup_secs.store(now, Ordering::Relaxed);
            clients.retain(|_, entry| {
                now.saturating_sub(entry.last_seen_secs.load(Ordering::Relaxed))
                    <= MAX_LIMITER_IDLE_SECS
            });
            if clients.len() < SHARD_MAX_ENTRIES {
                return;
            }
        }
        // Evict idle and single-request entries (`tat_ns <= now_ns + interval_ns`) first
        // so unseen-IP floods cannot evict actively rate-limited clients for fresh bursts.
        let single_req_horizon = now_ns.saturating_add(self.interval_ns);
        let mut entries: Vec<((bool, u64), ClientKey)> = clients
            .iter()
            .map(|(&k, entry)| {
                let throttled = entry.tat_ns.load(Ordering::Relaxed) > single_req_horizon;
                ((throttled, entry.last_seen_secs.load(Ordering::Relaxed)), k)
            })
            .collect();
        let excess = entries
            .len()
            .saturating_sub(SHARD_MAX_ENTRIES.saturating_sub(EVICT_BATCH_SIZE));
        let remove_count = excess.max(1).min(entries.len());
        if remove_count < entries.len() {
            entries.select_nth_unstable_by_key(remove_count - 1, |(sort_key, _)| *sort_key);
        }
        for (_, key) in entries.into_iter().take(remove_count) {
            clients.remove(&key);
        }
    }

    pub fn cleanup_stale(&self) {
        let now = now_monotonic_secs();
        for shard in &self.shards {
            shard.clients.write().retain(|_, entry| {
                now.saturating_sub(entry.last_seen_secs.load(Ordering::Relaxed))
                    <= MAX_LIMITER_IDLE_SECS
            });
        }
    }
}

/// Scale a route's burst proportionally to the default 500/min -> 220 burst ratio.
pub fn default_burst_for_rpm(rpm: u32) -> u32 {
    let scaled =
        (u64::from(rpm) * u64::from(DEFAULT_GENERAL_BURST)) / u64::from(DEFAULT_GENERAL_RPM);
    scaled.clamp(1, u64::from(MAX_ROUTE_BURST)) as u32
}

/// Validate a route's persisted rate-limit configuration.
/// `None` uses the default limit; `Some(0)` disables limiting; `Some(1..=MAX_ROUTE_RPM)`
/// configures a custom per-route limiter with an optional custom burst.
pub fn validate_route_rate_limit(
    rpm: Option<u32>,
    burst: Option<u32>,
) -> Result<(Option<u32>, Option<u32>), &'static str> {
    match (rpm, burst) {
        (None, None) => Ok((None, None)),
        (Some(0), None) => Ok((Some(0), None)),
        (Some(0), Some(_)) => Err("rate_limit_burst cannot be set when rate limiting is disabled"),
        (None, Some(_)) => Err("rate_limit_rpm is required when rate_limit_burst is set"),
        (Some(r), b) => {
            if r > MAX_ROUTE_RPM {
                return Err("rate_limit_rpm exceeds maximum");
            }
            if let Some(b_val) = b
                && (b_val == 0 || b_val > MAX_ROUTE_BURST)
            {
                return Err("rate_limit_burst must be between 1 and 100000");
            }
            Ok((Some(r), b))
        }
    }
}

/// Runtime rate-limit policy for a single published route.
pub enum RouteRateLimit {
    /// Share the proxy's default per-client general tier (500/min, burst 220).
    Default,
    /// Skip rate limiting for requests matching this route.
    Disabled,
    /// Dedicated per-route GCRA tier.
    Custom(Arc<RateTier>),
}

impl std::fmt::Debug for RouteRateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Default => f.write_str("Default"),
            Self::Disabled => f.write_str("Disabled"),
            Self::Custom(_) => f.write_str("Custom(..)"),
        }
    }
}

impl RouteRateLimit {
    pub fn from_config(rpm: Option<u32>, burst: Option<u32>) -> Self {
        match rpm {
            None => Self::Default,
            Some(0) => Self::Disabled,
            Some(r) => {
                let r = r.min(MAX_ROUTE_RPM);
                let b =
                    burst.map_or_else(|| default_burst_for_rpm(r), |b| b.clamp(1, MAX_ROUTE_BURST));
                Self::Custom(Arc::new(RateTier::new(r, b)))
            }
        }
    }
}

/// Per-client limits on the HTTPS edge.
pub struct RateLimiter {
    /// Every request; sized for media clients that fetch many thumbnails at once.
    pub general: RateTier,
    /// Admin login.
    pub auth: RateTier,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            general: RateTier::new(DEFAULT_GENERAL_RPM, DEFAULT_GENERAL_BURST),
            auth: RateTier::new(40, 15),
        }
    }
}

impl RateLimiter {
    /// Drop idle entries (driven by the proxy maintenance tick).
    pub fn cleanup_stale(&self) {
        self.general.cleanup_stale();
        self.auth.cleanup_stale();
    }
}

/// Bounded per-client concurrency guard (IPv4 `/32` or IPv6 `/64`) backed by a
/// global semaphore so a single client cannot exhaust shared connection/stream slots.
pub struct ActiveClientLimiter {
    max_per_client: usize,
    global: Arc<tokio::sync::Semaphore>,
    counts: Arc<Mutex<HashMap<ClientKey, usize>>>,
}

/// RAII permit acquired from [`ActiveClientLimiter::try_acquire`].
pub struct ActiveClientPermit {
    key: ClientKey,
    counts: Arc<Mutex<HashMap<ClientKey, usize>>>,
    _global: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for ActiveClientPermit {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(n) = counts.get_mut(&self.key) {
            if *n <= 1 {
                counts.remove(&self.key);
            } else {
                *n -= 1;
            }
        }
    }
}

impl ActiveClientLimiter {
    pub fn new(max_global: usize, max_per_client: usize) -> Self {
        Self {
            max_per_client,
            global: Arc::new(tokio::sync::Semaphore::new(max_global)),
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn try_acquire(&self, key: ClientKey) -> Option<ActiveClientPermit> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let mut counts = self.counts.lock();
        if counts.get(&key).copied().unwrap_or(0) >= self.max_per_client {
            return None;
        }
        *counts.entry(key).or_insert(0) += 1;
        drop(counts);
        Some(ActiveClientPermit {
            key,
            counts: Arc::clone(&self.counts),
            _global: global,
        })
    }
}

/// The rate-limit key for a client: an IPv4 address whole, an IPv6 address by its
/// /64. One IPv6 host holds a whole /64, so keying on the full address would hand it
/// 2^64 fresh budgets.
pub fn client_key(ip: IpAddr) -> ClientKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => ClientKey::V4(v4),
        IpAddr::V6(v6) => ClientKey::V6Prefix((u128::from(v6) >> 64) as u64),
    }
}

/// Paths under the stricter login limit.
pub fn is_auth_sensitive_path(path: &str) -> bool {
    path.starts_with("/api/auth/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_oldest_entry_when_capacity_is_reached() {
        let tier = RateTier::new(60, 1);
        // Pick keys that all land on shard 0 to exercise shard eviction deterministically.
        let keys: Vec<ClientKey> = (0u32..)
            .map(|n| ClientKey::V4(Ipv4Addr::from(0xc000_0200 + n)))
            .filter(|k| k.shard_index() == 0)
            .take(SHARD_MAX_ENTRIES + 1)
            .collect();
        for &k in &keys[..SHARD_MAX_ENTRIES] {
            tier.check(k);
        }
        let oldest = keys[1];
        let newest = keys[2];
        let incoming = keys[SHARD_MAX_ENTRIES];
        let now = now_monotonic_secs();
        {
            let clients = tier.shards[0].clients.read();
            clients[&oldest]
                .last_seen_secs
                .store(now.saturating_sub(5), Ordering::Relaxed);
            clients[&newest]
                .last_seen_secs
                .store(now + 10, Ordering::Relaxed);
        }

        tier.check(incoming);
        let clients = tier.shards[0].clients.read();
        assert!(!clients.contains_key(&oldest), "the least recent key goes");
        assert!(clients.contains_key(&newest));
        assert!(clients.contains_key(&incoming));
        assert!(clients.len() <= SHARD_MAX_ENTRIES);
    }

    #[test]
    fn login_tier_caps_burst_independently_of_general_traffic() {
        let limiter = RateLimiter::default();
        let ip = client_key("203.0.113.7".parse().expect("ip"));
        for i in 0..15 {
            assert!(limiter.auth.check(ip), "login attempt {i} within burst");
        }
        assert!(!limiter.auth.check(ip), "login burst must be capped");
        assert!(
            limiter.general.check(ip),
            "general traffic keeps its own budget"
        );
    }

    #[test]
    fn client_key_collapses_ipv6_to_its_prefix_only() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(
            client_key(ip("2001:db8:1:2::1")),
            client_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        assert_ne!(
            client_key(ip("2001:db8:1:2::1")),
            client_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(
            client_key(ip("203.0.113.9")),
            client_key(ip("::ffff:203.0.113.9"))
        );
    }

    #[test]
    fn route_rate_limit_validation_and_policy_mapping() {
        assert_eq!(validate_route_rate_limit(None, None), Ok((None, None)));
        assert_eq!(
            validate_route_rate_limit(Some(0), None),
            Ok((Some(0), None))
        );
        assert_eq!(
            validate_route_rate_limit(Some(1200), Some(300)),
            Ok((Some(1200), Some(300)))
        );
        assert!(validate_route_rate_limit(Some(0), Some(10)).is_err());
        assert!(validate_route_rate_limit(None, Some(10)).is_err());
        assert!(validate_route_rate_limit(Some(100), Some(0)).is_err());
        assert!(validate_route_rate_limit(Some(MAX_ROUTE_RPM + 1), None).is_err());
        assert!(validate_route_rate_limit(Some(100), Some(MAX_ROUTE_BURST + 1)).is_err());

        assert_eq!(
            default_burst_for_rpm(DEFAULT_GENERAL_RPM),
            DEFAULT_GENERAL_BURST
        );
        assert_eq!(default_burst_for_rpm(1), 1);

        assert!(matches!(
            RouteRateLimit::from_config(None, None),
            RouteRateLimit::Default
        ));
        assert!(matches!(
            RouteRateLimit::from_config(Some(0), None),
            RouteRateLimit::Disabled
        ));
        let RouteRateLimit::Custom(tier) = RouteRateLimit::from_config(Some(60), Some(3)) else {
            panic!("expected Custom tier");
        };
        let ip = client_key("203.0.113.5".parse().expect("ip"));
        assert!(tier.check(ip));
        assert!(tier.check(ip));
        assert!(tier.check(ip));
        assert!(
            !tier.check(ip),
            "custom burst of 3 must cap the 4th request"
        );
    }

    #[test]
    fn eviction_prefers_unthrottled_entries_over_actively_throttled_ones() {
        let tier = RateTier::new(40, 15);
        let keys: Vec<ClientKey> = (0u32..)
            .map(|n| ClientKey::V4(Ipv4Addr::from(0xc633_6400 + n)))
            .filter(|k| k.shard_index() == 0)
            .take(SHARD_MAX_ENTRIES + 1)
            .collect();
        let (throttled, flood_keys, incoming) = (
            keys[0],
            &keys[1..SHARD_MAX_ENTRIES],
            keys[SHARD_MAX_ENTRIES],
        );
        // Exhaust burst on `throttled`, then fill the rest of the shard with fresh
        // 1-request flood IPs (whose real `tat_ns` is `now_ns + interval_ns`).
        for _ in 0..15 {
            assert!(tier.check(throttled));
        }
        assert!(!tier.check(throttled));
        for &k in flood_keys {
            assert!(tier.check(k));
        }
        // Age `throttled` so only the throttled classification protects it over newer flood IPs.
        let now_secs = now_monotonic_secs();
        {
            let clients = tier.shards[0].clients.read();
            clients[&throttled]
                .last_seen_secs
                .store(now_secs.saturating_sub(10), Ordering::Relaxed);
            for &k in flood_keys {
                clients[&k]
                    .last_seen_secs
                    .store(now_secs + 10, Ordering::Relaxed);
            }
        }
        tier.check(incoming);
        let clients = tier.shards[0].clients.read();
        assert_eq!(
            flood_keys
                .iter()
                .filter(|k| !clients.contains_key(k))
                .count(),
            EVICT_BATCH_SIZE
        );
        assert!(clients.contains_key(&throttled));
    }

    #[test]
    fn active_client_limiter_enforces_per_client_and_global_caps() {
        let limiter = ActiveClientLimiter::new(3, 2);
        let a = client_key("203.0.113.1".parse().unwrap());
        let b = client_key("203.0.113.2".parse().unwrap());
        let p1 = limiter.try_acquire(a).expect("slot 1 for a");
        let p2 = limiter.try_acquire(a).expect("slot 2 for a");
        assert!(limiter.try_acquire(a).is_none(), "per-client cap reached");
        let p3 = limiter
            .try_acquire(b)
            .expect("b can still take global slot 3");
        assert!(limiter.try_acquire(b).is_none(), "global cap reached");
        drop(p1);
        let _p4 = limiter.try_acquire(a).expect("released slot reused");
        drop((p2, p3));
    }
}
