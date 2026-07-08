use std::time::Duration;

use dns_wire::OwnedRecord;
// `tokio::time::Instant` (not `std::time::Instant`) so that tests using
// `tokio::time::pause`/`advance` can deterministically fast-forward TTL
// expiry instead of needing real wall-clock sleeps.
use tokio::time::Instant;

/// What kind of answer a cache entry represents. Negative entries carry
/// the SOA record they were derived from, since the negative TTL (RFC
/// 2308) is computed from that SOA's fields, not from the query itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Positive,
    NegativeNxDomain { soa: OwnedRecord },
    NegativeNoData { soa: OwnedRecord },
}

impl EntryKind {
    pub fn is_negative(&self) -> bool {
        !matches!(self, EntryKind::Positive)
    }
}

/// A cached answer: either a positive RRset or a negative (NXDOMAIN/NODATA)
/// proof, with a TTL tracked relative to insertion time (Blueprint Section
/// 3: "the cache must systematically decrement this TTL relative to the
/// storage epoch time").
#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub records: Vec<OwnedRecord>,
    pub kind: EntryKind,
    pub inserted_at: Instant,
    pub ttl: Duration,
}

impl CacheEntry {
    pub fn positive(records: Vec<OwnedRecord>, ttl: Duration) -> Self {
        CacheEntry {
            records,
            kind: EntryKind::Positive,
            inserted_at: Instant::now(),
            ttl,
        }
    }

    pub fn negative(kind: EntryKind, ttl: Duration) -> Self {
        CacheEntry {
            records: Vec::new(),
            kind,
            inserted_at: Instant::now(),
            ttl,
        }
    }

    pub fn is_expired(&self) -> bool {
        self.inserted_at.elapsed() >= self.ttl
    }

    pub fn remaining_ttl(&self) -> Duration {
        self.ttl.saturating_sub(self.inserted_at.elapsed())
    }

    /// Fraction of the original TTL still remaining, in `[0.0, 1.0]`. Used
    /// by the resolver's prefetch logic (Blueprint Section 3/6: refresh in
    /// the background once remaining TTL drops under 10% of the original).
    pub fn remaining_ttl_ratio(&self) -> f64 {
        if self.ttl.is_zero() {
            return 0.0;
        }
        (self.remaining_ttl().as_secs_f64() / self.ttl.as_secs_f64()).clamp(0.0, 1.0)
    }

    /// Rough heap footprint estimate used for the cache's byte-budget
    /// eviction accounting (`max_memory_bytes` in the Section 18 config).
    pub fn approx_size_bytes(&self) -> usize {
        std::mem::size_of::<CacheEntry>() + self.records.len() * 128
    }
}
