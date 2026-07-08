//! `dns-resolver`: the recursive resolution state machine — Blueprint
//! Section 15 Phase 3, plus the Section 6 optimizations (prefetching,
//! Section 11's MaginotDNS-mitigated forwarder mode).

pub mod bailiwick;
pub mod context;
pub mod error;
pub mod forwarder_mode;
pub mod parallel_query;
pub mod prefetch;
pub mod root_hints;
pub mod srtt;
pub mod state_machine;
pub mod zone_cut;

pub use context::ResolverContext;
pub use error::ResolverError;
pub use forwarder_mode::{resolve_via_forwarder, ForwarderContext};
pub use state_machine::{refresh_entry, resolve, ResolveOutcome};
