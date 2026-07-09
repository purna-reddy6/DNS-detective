//! `dns-zonedb`: the authoritative zone database — an RFC 1035 master-file
//! parser, a reversed-label radix trie, dynamic updates (RFC 2136) with a
//! crash-safe journal, and zone transfer (AXFR/IXFR) data shapes.
//!
//! Implements Blueprint Section 15 Phase 4 (plus the Phase 11 transfer
//! primitives, whose actual network orchestration lives in `authorityd`).

pub mod backend;
pub mod dynamic_update;
pub mod journal;
pub mod radix;
pub mod xfr;
pub mod zonefile;

pub use backend::{memory::MemoryZoneBackend, DbError, LookupStatus, ZoneBackend};
pub use dynamic_update::{verify_tsig_mac, TsigKey, ZoneChange};
pub use journal::Journal;
pub use radix::RadixDb;
pub use xfr::{produce_axfr, produce_ixfr, parse_xfr_response, IxfrDelta, IxfrHistory, XfrResponseKind};
pub use zonefile::{parse_zone_file, parse_zone_str, ParsedZone, ZoneFileError};
