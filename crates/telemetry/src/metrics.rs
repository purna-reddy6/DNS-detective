use std::time::Duration;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

/// Installs the process-wide Prometheus metrics recorder (Blueprint
/// Section 15 Phase 10: "export performance metrics... using Prometheus
/// format"). Call once at startup; the returned handle renders the
/// current metric state on demand for the `/metrics` HTTP endpoint.
pub fn install_recorder() -> PrometheusHandle {
    PrometheusBuilder::new()
        .install_recorder()
        .expect("failed to install Prometheus recorder (already installed?)")
}

/// Records one completed query: total count (by transport + response
/// code) and response latency.
pub fn record_query(transport: &str, rcode: &str, latency: Duration) {
    metrics::counter!("dns_queries_total", "transport" => transport.to_string(), "rcode" => rcode.to_string()).increment(1);
    metrics::histogram!("dns_response_latency_seconds", "transport" => transport.to_string()).record(latency.as_secs_f64());
}

/// Records a cache lookup outcome, for the cache-hit-ratio metric.
pub fn record_cache_lookup(hit: bool) {
    let result = if hit { "hit" } else { "miss" };
    metrics::counter!("dns_cache_lookups_total", "result" => result).increment(1);
}

/// Records an error of a given kind (e.g. "servfail", "timeout",
/// "codec_error").
pub fn record_error(kind: &str) {
    metrics::counter!("dns_errors_total", "kind" => kind.to_string()).increment(1);
}

/// Updates the current total number of entries the cache holds (a gauge,
/// since it goes up and down rather than only accumulating).
pub fn set_cache_size(entries: f64) {
    metrics::gauge!("dns_cache_entries").set(entries);
}

#[cfg(test)]
mod tests {
    use super::*;

    // The Prometheus recorder is a process-wide global, so only one test
    // in this crate installs it (further calls would error) -- this is
    // the sole test exercising `install_recorder`/the recording helpers.
    #[test]
    fn recorder_installs_and_renders_expected_metric_names() {
        let handle = install_recorder();

        record_query("udp", "NOERROR", Duration::from_millis(12));
        record_cache_lookup(true);
        record_cache_lookup(false);
        record_error("timeout");
        set_cache_size(42.0);

        let rendered = handle.render();
        assert!(rendered.contains("dns_queries_total"));
        assert!(rendered.contains("dns_cache_lookups_total"));
        assert!(rendered.contains("dns_errors_total"));
        assert!(rendered.contains("dns_cache_entries"));
        assert!(rendered.contains("dns_response_latency_seconds"));
    }
}
