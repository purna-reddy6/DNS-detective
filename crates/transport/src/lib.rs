//! `dns-transport`: the async network transport engine — UDP/TCP now
//! (Phase 2), DoT/DoH/DoQ layered on top in later phases (7-9).
//!
//! The `QueryHandler` trait in `handler.rs` decouples every listener from
//! whatever produces answers, so the same UDP/TCP/DoT/DoH/DoQ code paths
//! serve both the recursive resolver (Phase 3) and the authoritative
//! server (Phase 4) without duplication.

pub mod backoff;
pub mod cookies;
pub mod doh;
pub mod doq;
pub mod dot;
pub mod error;
pub mod handler;
pub mod platform;
pub mod rrl;
pub mod sharded;
pub mod tcp;
pub mod udp;
pub mod upstream;

pub use error::TransportError;
pub use handler::{ClientContext, QueryHandler, StubHandler, TransportKind};
pub use rrl::{RateLimitedHandler, RateLimiter};
pub use sharded::bind_reuseport_udp;
pub use upstream::{QueryOptions, UpstreamClient};

/// Ensures a `rustls` crypto provider is installed process-wide before any
/// TLS/QUIC config is built. Cargo unifies feature flags for a shared
/// dependency across an entire build graph (e.g. `cargo test --workspace`
/// compiles every crate's dev-dependencies together), so which of
/// `ring`/`aws-lc-rs` ends up enabled for `rustls` can vary depending on
/// what else is being built alongside this crate (`reqwest`'s
/// `rustls-tls` feature, pulled in as a dev-dependency in several crates,
/// defaults to `aws-lc-rs`) — leaving *both* enabled, which `rustls`
/// refuses to auto-resolve. Calling this before constructing any
/// `ServerConfig`/`ClientConfig` pins the choice explicitly and
/// deterministically. Safe to call repeatedly (`install_default` only
/// succeeds once per process; later calls are ignored).
pub fn ensure_crypto_provider() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}
