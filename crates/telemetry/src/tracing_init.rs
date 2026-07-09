use tracing_subscriber::EnvFilter;

/// Initializes structured logging, controllable via the standard
/// `RUST_LOG` environment variable (defaulting to `info`).
///
/// An OpenTelemetry OTLP exporter is deliberately *not* implemented here:
/// it would need `opentelemetry`/`opentelemetry-otlp` dependencies and a
/// live collector to exercise end-to-end, and this project has no such
/// collector available to verify against in this environment. Adding
/// exporter code that can only be confirmed to "compile" (not to actually
/// deliver telemetry anywhere) would overstate what's been verified;
/// tracing to stdout/stderr, which every deployment can already observe,
/// is what's implemented and tested.
pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
