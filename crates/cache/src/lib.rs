//! `dns-cache`: concurrent 2Q caching engine with RFC 2308 negative
//! caching, active TTL expiration, and (from Phase 6 onward) RFC 8198
//! aggressive negative caching via cached NSEC/NSEC3 non-existence ranges.
//!
//! Implements Blueprint Section 15 Phase 5, built ahead of its nominal
//! position in the roadmap because Phase 3's recursive resolver needs a
//! real, working cache to operate against rather than a throwaway
//! placeholder later discarded.

pub mod cache;
pub mod entry;
pub mod negative;
pub mod nsec_range;
pub mod two_queue;

pub use cache::{CacheError, DnsCache, SegmentedCache};
pub use entry::{CacheEntry, EntryKind};
pub use negative::negative_ttl;
pub use nsec_range::{NonExistenceProof, NsecRangeStore};
