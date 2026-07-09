//! `dns-telemetry`: Prometheus metrics and structured tracing — Blueprint
//! Section 15 Phase 10.

pub mod http_endpoint;
pub mod metrics;
pub mod tracing_init;

pub use http_endpoint::{metrics_router, serve_metrics};
pub use metrics::{install_recorder, record_cache_lookup, record_error, record_query, set_cache_size};
pub use tracing_init::init_tracing;
