use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::Engine;
use serde::Deserialize;

use crate::handler::{ClientContext, QueryHandler, TransportKind};

const DNS_MESSAGE_MIME: &str = "application/dns-message";

/// A placeholder used for `ClientContext::peer` on the DoH path. Getting
/// the real peer address to every handler invocation would require either
/// axum's `ConnectInfo` (which needs its `into_make_service_with_connect_
/// info` listener wrapper — awkward to combine with manually TLS-wrapping
/// each accepted connection, which DoH's serving-over-TLS-1.3 path needs
/// to do) or a per-connection `Extension` layer. Since no handler in this
/// project makes a security decision based on `ClientContext::peer` for
/// DoH specifically (unlike UDP/TCP/DoT, where the real peer comes for
/// free from the socket accept), this is a deliberate simplification
/// rather than plumbing either mechanism through for no behavioral gain.
const UNKNOWN_PEER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

#[derive(Clone)]
struct DohState {
    handler: Arc<dyn QueryHandler>,
}

#[derive(Deserialize)]
struct DohGetParams {
    dns: String,
}

/// RFC 8484 DNS-over-HTTPS: a raw wire-format query in the POST body (or
/// base64url-encoded in a `?dns=` query parameter for GET), both using
/// the `application/dns-message` content type. Returns a plain `Router`
/// (a `tower::Service`), servable either via `axum::serve` directly (plain
/// HTTP, used in this module's own tests) or manually over a per-
/// connection-accepted TLS stream (`resolverd`'s DoH-over-TLS wiring).
pub fn doh_router(handler: Arc<dyn QueryHandler>) -> Router {
    let state = DohState { handler };
    Router::new()
        .route("/dns-query", post(handle_post).get(handle_get))
        .with_state(state)
}

fn dns_message_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(axum::http::header::CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE_MIME));
    headers
}

async fn handle_post(State(state): State<DohState>, body: Bytes) -> Response {
    respond(&state, body.to_vec()).await
}

async fn handle_get(State(state): State<DohState>, Query(params): Query<DohGetParams>) -> Response {
    let Ok(query_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(params.dns.as_bytes()) else {
        return (StatusCode::BAD_REQUEST, "invalid base64url in 'dns' parameter").into_response();
    };
    respond(&state, query_bytes).await
}

async fn respond(state: &DohState, query: Vec<u8>) -> Response {
    let ctx = ClientContext {
        peer: UNKNOWN_PEER,
        transport: TransportKind::Doh,
        is_encrypted: true,
    };
    let response_bytes = state.handler.handle(query, ctx).await;
    if response_bytes.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    (StatusCode::OK, dns_message_headers(), response_bytes).into_response()
}

/// Serves the DoH router over TLS 1.3: each accepted TCP connection is
/// wrapped in a TLS stream and handed to `hyper_util`'s connection driver
/// directly (rather than `axum::serve`, which owns its own listener loop
/// and doesn't have a built-in hook for per-connection TLS wrapping).
pub async fn serve_doh_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    handler: Arc<dyn QueryHandler>,
) -> std::io::Result<()> {
    let app = doh_router(handler);
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, %peer, "DoH TLS handshake failed");
                    return;
                }
            };
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let hyper_service = hyper_util::service::TowerToHyperService::new(app);
            if let Err(e) = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(io, hyper_service)
                .await
            {
                tracing::warn!(error = %e, %peer, "DoH connection error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::StubHandler;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    fn build_query(qname_labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&7u16.to_be_bytes());
        buf.push(0x01);
        buf.push(0x00);
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        for l in qname_labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf
    }

    async fn spawn_server(handler: Arc<dyn QueryHandler>) -> SocketAddr {
        let app = doh_router(handler);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn post_and_get_round_trip_over_real_http() {
        let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(127, 0, 0, 77),
        });
        let addr = spawn_server(handler).await;
        let client = reqwest::Client::new();
        let query = build_query(&["www", "doh-test"], dns_wire::qtype::A);

        // POST
        let resp = client
            .post(format!("http://{addr}/dns-query"))
            .header("content-type", DNS_MESSAGE_MIME)
            .body(query.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("content-type").unwrap(), DNS_MESSAGE_MIME);
        let body = resp.bytes().await.unwrap();
        let msg = dns_wire::Message::decode(&body).unwrap();
        assert_eq!(msg.answers[0].rdata, dns_wire::RData::A([127, 0, 0, 77]));

        // GET with base64url-encoded query
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&query);
        let resp = client.get(format!("http://{addr}/dns-query?dns={encoded}")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.bytes().await.unwrap();
        let msg = dns_wire::Message::decode(&body).unwrap();
        assert_eq!(msg.answers[0].rdata, dns_wire::RData::A([127, 0, 0, 77]));
    }
}
