use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;

use crate::entry::CacheEntry;
use crate::two_queue::TwoQueueShard;

#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cache is over its configured memory budget and could not admit the entry")]
    OverBudget,
}

/// The cache abstraction shared by the resolver and (for EDNS/cookie
/// bookkeeping) the authoritative server, matching Blueprint Section 5's
/// `DnsCache` trait.
pub trait DnsCache: Send + Sync {
    fn get(&self, name: &str, qtype: u16) -> Option<CacheEntry>;
    fn insert(&self, name: &str, qtype: u16, entry: CacheEntry) -> Result<(), CacheError>;
    fn invalidate(&self, name: &str);
}

fn shard_index(name_lower: &str, num_shards: usize) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    name_lower.hash(&mut hasher);
    (hasher.finish() as usize) % num_shards
}

/// A sharded, concurrent, 2Q-backed cache. Sharding by (lowercased) owner
/// name — rather than by `(name, qtype)` — means every record type for a
/// given name lands in the same shard, which keeps `invalidate(name)`
/// (used when a CNAME chase or zone update needs to drop everything known
/// about a name) a single-shard operation.
pub struct SegmentedCache {
    shards: Vec<Arc<TwoQueueShard>>,
    max_memory_bytes: usize,
}

impl SegmentedCache {
    pub fn new(num_shards: usize, per_shard_capacity: usize, max_memory_bytes: usize) -> Self {
        let shards = (0..num_shards.max(1))
            .map(|_| Arc::new(TwoQueueShard::new(per_shard_capacity)))
            .collect();
        SegmentedCache {
            shards,
            max_memory_bytes,
        }
    }

    /// Spawns a background task that periodically evicts expired entries
    /// (active TTL expiration, Blueprint Section 5 Phase 5) and enforces
    /// the memory budget. Returns the `JoinHandle` so callers can manage
    /// its lifetime; dropping/aborting it simply stops proactive sweeping
    /// (lazy expiry on `get()` still applies).
    pub fn spawn_sweeper(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                cache.sweep();
            }
        })
    }

    pub fn sweep(&self) {
        let per_shard_budget = self.max_memory_bytes / self.shards.len().max(1);
        for shard in &self.shards {
            shard.sweep_expired();
            if per_shard_budget > 0 {
                shard.evict_until_under_budget(per_shard_budget);
            }
        }
    }

    pub fn total_entries(&self) -> usize {
        self.shards.iter().map(|s| s.len()).sum()
    }
}

impl DnsCache for SegmentedCache {
    fn get(&self, name: &str, qtype: u16) -> Option<CacheEntry> {
        let name_lower = name.to_ascii_lowercase();
        let idx = shard_index(&name_lower, self.shards.len());
        self.shards[idx].get(&(name_lower, qtype))
    }

    fn insert(&self, name: &str, qtype: u16, entry: CacheEntry) -> Result<(), CacheError> {
        let name_lower = name.to_ascii_lowercase();
        let idx = shard_index(&name_lower, self.shards.len());
        self.shards[idx].insert((name_lower, qtype), entry);
        Ok(())
    }

    fn invalidate(&self, name: &str) {
        let name_lower = name.to_ascii_lowercase();
        let idx = shard_index(&name_lower, self.shards.len());
        self.shards[idx].retain_name(|n| n != name_lower);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::EntryKind;
    use crate::negative::negative_ttl;
    use dns_wire::{OwnedName, OwnedRData, OwnedRecord};

    fn make_soa(minimum: u32, ttl: u32) -> OwnedRecord {
        OwnedRecord {
            name: OwnedName::from_ascii("example.com").unwrap(),
            rtype: dns_wire::qtype::SOA,
            rclass: dns_wire::qclass::IN,
            ttl,
            rdata: OwnedRData::Soa {
                mname: OwnedName::from_ascii("ns1.example.com").unwrap(),
                rname: OwnedName::from_ascii("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum,
            },
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entries_are_evicted_and_return_none() {
        let cache = SegmentedCache::new(4, 64, 4 * 1024 * 1024);
        cache
            .insert(
                "expiring.example",
                dns_wire::qtype::A,
                CacheEntry::positive(Vec::new(), Duration::from_secs(1)),
            )
            .unwrap();
        assert!(cache.get("expiring.example", dns_wire::qtype::A).is_some());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            cache.get("expiring.example", dns_wire::qtype::A).is_none(),
            "expired entry must not be returned"
        );
    }

    #[test]
    fn negative_entry_round_trips_with_rfc2308_ttl() {
        let cache = SegmentedCache::new(4, 64, 4 * 1024 * 1024);
        let soa = make_soa(300, 3600);
        let ttl = negative_ttl(300, 3600);
        cache
            .insert(
                "nx.example.com",
                dns_wire::qtype::A,
                CacheEntry::negative(EntryKind::NegativeNxDomain { soa: soa.clone() }, ttl),
            )
            .unwrap();
        let got = cache.get("nx.example.com", dns_wire::qtype::A).unwrap();
        assert_eq!(got.kind, EntryKind::NegativeNxDomain { soa });
        assert_eq!(got.ttl, Duration::from_secs(300));
    }

    #[test]
    fn invalidate_removes_every_qtype_for_a_name() {
        let cache = SegmentedCache::new(4, 64, 4 * 1024 * 1024);
        cache
            .insert("multi.example", dns_wire::qtype::A, CacheEntry::positive(Vec::new(), Duration::from_secs(300)))
            .unwrap();
        cache
            .insert("multi.example", dns_wire::qtype::AAAA, CacheEntry::positive(Vec::new(), Duration::from_secs(300)))
            .unwrap();
        cache.invalidate("multi.example");
        assert!(cache.get("multi.example", dns_wire::qtype::A).is_none());
        assert!(cache.get("multi.example", dns_wire::qtype::AAAA).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_get_insert_stress_does_not_panic_or_deadlock() {
        let cache = Arc::new(SegmentedCache::new(8, 256, 16 * 1024 * 1024));
        let mut tasks = Vec::new();
        for t in 0..10 {
            let cache = Arc::clone(&cache);
            tasks.push(tokio::spawn(async move {
                for i in 0..1000 {
                    let name = format!("stress{}.example", (t * 1000 + i) % 200);
                    if i % 3 == 0 {
                        let _ = cache.get(&name, dns_wire::qtype::A);
                    } else {
                        cache
                            .insert(&name, dns_wire::qtype::A, CacheEntry::positive(Vec::new(), Duration::from_secs(60)))
                            .unwrap();
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }
}
