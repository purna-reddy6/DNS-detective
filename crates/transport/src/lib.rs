//! `dns-transport`: the async network transport engine — UDP/TCP now
//! (Phase 2), DoT/DoH/DoQ layered on top in later phases (7-9).
//!
//! The `QueryHandler` trait in `handler.rs` decouples every listener from
//! whatever produces answers, so the same UDP/TCP/DoT/DoH/DoQ code paths
//! serve both the recursive resolver (Phase 3) and the authoritative
//! server (Phase 4) without duplication.

pub mod backoff;
pub mod error;
pub mod handler;
pub mod tcp;
pub mod udp;
pub mod upstream;

pub use error::TransportError;
pub use handler::{ClientContext, QueryHandler, StubHandler, TransportKind};
pub use upstream::{QueryOptions, UpstreamClient};
