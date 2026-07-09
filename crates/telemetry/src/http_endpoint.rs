use axum::extract::State;
use axum::routing::get;
use axum::Router;
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpListener;

async fn metrics_handler(State(handle): State<PrometheusHandle>) -> String {
    handle.render()
}

/// Builds the `GET /metrics` router (Blueprint Section 17: "each DNS
/// engine exposes metrics in Prometheus format via an isolated HTTP
/// endpoint").
pub fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new().route("/metrics", get(metrics_handler)).with_state(handle)
}

/// Serves the metrics endpoint on an already-bound listener.
pub async fn serve_metrics(listener: TcpListener, handle: PrometheusHandle) -> std::io::Result<()> {
    let app = metrics_router(handle);
    axum::serve(listener, app).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrics_exporter_prometheus::PrometheusBuilder;

    /// Uses a standalone (not process-globally-installed) recorder handle,
    /// so this test doesn't conflict with `metrics.rs`'s own test
    /// installing the *global* recorder in the same test binary. This
    /// verifies the HTTP serving plumbing itself: a real TCP listener,
    /// a real HTTP GET, and a 200 response whose body is the handle's
    /// rendered (here, empty-but-valid) Prometheus text output.
    #[tokio::test]
    async fn metrics_endpoint_serves_over_real_http() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_metrics(listener, handle));

        let resp = reqwest::get(format!("http://{addr}/metrics")).await.unwrap();
        assert_eq!(resp.status(), 200);
        // An empty-but-well-formed response is a valid Prometheus
        // exposition (no samples yet); the meaningful assertion here is
        // that the endpoint is reachable and returns 200 at all.
        let _body = resp.text().await.unwrap();
    }
}
