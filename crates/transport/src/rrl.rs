use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dashmap::DashMap;
use dns_wire::Message;

use crate::handler::{ClientContext, QueryHandler};

/// Groups a client into a subnet (not a single address) for rate-limiting
/// purposes, per Blueprint Section 8/18: "the engine hashes the client's
/// subnet, query type, and response state" — grouping by subnet (rather
/// than exact address) is what makes RRL effective against a botnet using
/// many addresses within one network, not just a single repeated source.
fn subnet_key(ip: IpAddr, v4_mask: u8, v6_mask: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if v4_mask >= 32 { u32::MAX } else { !0u32 << (32 - v4_mask) };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if v6_mask >= 128 { u128::MAX } else { !0u128 << (128 - v6_mask) };
            IpAddr::V6((bits & mask).into())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RrlKey {
    subnet: IpAddr,
    qtype: u16,
}

struct Window {
    count: u32,
    started_at: Instant,
}

/// Response Rate Limiting (Blueprint Section 8): a fixed-window counter
/// per {client subnet, query type}. Once a subnet exceeds the configured
/// threshold within one window, subsequent responses in that window are
/// dropped (returning no packet at all) rather than answered — mitigating
/// DNS amplification, where an attacker spoofs a victim's source address
/// to draw a flood of large responses toward it.
pub struct RateLimiter {
    windows: DashMap<RrlKey, Window>,
    threshold_per_window: u32,
    window: Duration,
    v4_mask: u8,
    v6_mask: u8,
}

impl RateLimiter {
    pub fn new(threshold_per_second: u32, v4_mask: u8, v6_mask: u8) -> Self {
        RateLimiter {
            windows: DashMap::new(),
            threshold_per_window: threshold_per_second,
            window: Duration::from_secs(1),
            v4_mask,
            v6_mask,
        }
    }

    /// Returns `true` if this query should be answered, `false` if it
    /// should be dropped for exceeding the rate limit.
    pub fn check(&self, peer: IpAddr, qtype: u16) -> bool {
        let key = RrlKey {
            subnet: subnet_key(peer, self.v4_mask, self.v6_mask),
            qtype,
        };
        let now = Instant::now();
        let mut entry = self.windows.entry(key).or_insert_with(|| Window { count: 0, started_at: now });
        if now.duration_since(entry.started_at) >= self.window {
            entry.count = 0;
            entry.started_at = now;
        }
        entry.count += 1;
        entry.count <= self.threshold_per_window
    }
}

/// A `QueryHandler` wrapper applying RRL before delegating to the real
/// handler — any listener (UDP/TCP/DoT/DoH/DoQ) gets rate limiting for
/// free just by wrapping its handler, with no transport-layer changes.
pub struct RateLimitedHandler {
    pub inner: Arc<dyn QueryHandler>,
    pub limiter: Arc<RateLimiter>,
}

#[async_trait]
impl QueryHandler for RateLimitedHandler {
    async fn handle(&self, query: Vec<u8>, ctx: ClientContext) -> Vec<u8> {
        let qtype = Message::decode(&query).ok().and_then(|m| m.questions.first().map(|q| q.qtype)).unwrap_or(0);
        if !self.limiter.check(ctx.peer.ip(), qtype) {
            return Vec::new(); // dropped: no response sent
        }
        self.inner.handle(query, ctx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_the_threshold_then_drops() {
        let limiter = RateLimiter::new(5, 24, 64);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        for _ in 0..5 {
            assert!(limiter.check(ip, 1));
        }
        assert!(!limiter.check(ip, 1), "6th query in the window should be rate-limited");
    }

    #[test]
    fn groups_by_subnet_not_exact_address() {
        let limiter = RateLimiter::new(3, 24, 64);
        // Same /24 subnet, different last octet -- a botnet spread across
        // one network should still trip the shared subnet bucket.
        for i in 0..3u8 {
            let ip: IpAddr = format!("203.0.113.{}", 10 + i).parse().unwrap();
            assert!(limiter.check(ip, 1));
        }
        let next_ip: IpAddr = "203.0.113.99".parse().unwrap();
        assert!(!limiter.check(next_ip, 1), "still within the same /24, should share the bucket and be limited");
    }

    #[test]
    fn different_subnets_get_independent_budgets() {
        let limiter = RateLimiter::new(1, 24, 64);
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let b: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(limiter.check(a, 1));
        assert!(limiter.check(b, 1), "a different /24 subnet must have its own budget");
    }

    #[test]
    fn different_qtypes_get_independent_budgets() {
        let limiter = RateLimiter::new(1, 24, 64);
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(limiter.check(ip, dns_wire::qtype::A));
        assert!(limiter.check(ip, dns_wire::qtype::AAAA), "a different query type must have its own budget");
    }

    #[test]
    fn subnet_masking_ipv4() {
        let ip: IpAddr = "203.0.113.200".parse().unwrap();
        assert_eq!(subnet_key(ip, 24, 64), "203.0.113.0".parse::<IpAddr>().unwrap());
    }
}
