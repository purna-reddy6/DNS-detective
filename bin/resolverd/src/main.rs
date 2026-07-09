//! `resolverd`: the recursive DNS resolver daemon.
//!
//! Wires up the async transport engine (UDP/TCP from Phase 2, DoT/DoH/DoQ
//! from Phases 7-9) with the real recursive resolution state machine
//! (Phase 3) backed by the concurrent 2Q cache (Phase 5).

mod handler;

use std::sync::Arc;

use clap::Parser;
use dns_cache::SegmentedCache;
use dns_resolver::ResolverContext;
use dns_transport::{doh, doq, dot, tcp::serve_tcp, udp::serve_udp};
use handler::ResolverQueryHandler;
use tokio::net::{TcpListener, UdpSocket};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "resolverd", about = "DNS Detective recursive resolver daemon")]
struct Args {
    /// Address to bind all listeners on.
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,

    /// Port for plain UDP and TCP DNS service. Unprivileged by default;
    /// production deployment configs (deploy/) point this at 53.
    #[arg(long, default_value_t = 15353)]
    port: u16,

    /// Enable DoT/DoH/DoQ using the given PEM certificate + key pair
    /// (e.g. deploy/certs/dev.crt + deploy/certs/dev.key). If omitted,
    /// only plain UDP/TCP are served.
    #[arg(long)]
    tls_cert: Option<String>,
    #[arg(long)]
    tls_key: Option<String>,

    #[arg(long, default_value_t = 8853)]
    dot_port: u16,
    #[arg(long, default_value_t = 8443)]
    doh_port: u16,
    #[arg(long, default_value_t = 8854)]
    doq_port: u16,

    /// Port for the Prometheus /metrics endpoint.
    #[arg(long, default_value_t = 9153)]
    metrics_port: u16,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    dns_telemetry::init_tracing();
    dns_transport::ensure_crypto_provider();
    let args = Args::parse();
    let addr = format!("{}:{}", args.bind, args.port);

    let metrics_handle = dns_telemetry::install_recorder();
    let metrics_addr = format!("{}:{}", args.bind, args.metrics_port);
    let metrics_listener = TcpListener::bind(&metrics_addr).await?;
    info!(addr = %metrics_addr, "resolverd listening (metrics)");
    tokio::spawn(dns_telemetry::serve_metrics(metrics_listener, metrics_handle));

    let udp_sock = Arc::new(UdpSocket::bind(&addr).await?);
    let tcp_listener = TcpListener::bind(&addr).await?;
    info!(%addr, "resolverd listening (UDP + TCP)");

    let cache = Arc::new(SegmentedCache::new(16, 4096, 256 * 1024 * 1024));
    cache.spawn_sweeper(std::time::Duration::from_secs(5));
    let resolver_ctx = ResolverContext::new(cache);
    let inner_handler: Arc<dyn dns_transport::QueryHandler> = Arc::new(ResolverQueryHandler { ctx: resolver_ctx });
    // Response Rate Limiting (Blueprint Section 8/18): 1000 responses/sec
    // per {client /24 (v4) or /64 (v6) subnet, query type}, matching the
    // Section 18 config schema's default `queries_per_second_threshold`.
    let limiter = Arc::new(dns_transport::RateLimiter::new(1000, 24, 64));
    let handler: Arc<dyn dns_transport::QueryHandler> = Arc::new(dns_transport::RateLimitedHandler {
        inner: inner_handler,
        limiter,
    });

    let mut tasks: Vec<tokio::task::JoinHandle<std::io::Result<()>>> = Vec::new();
    tasks.push(tokio::spawn(serve_udp(udp_sock, handler.clone())));
    tasks.push(tokio::spawn(serve_tcp(tcp_listener, handler.clone())));

    if let (Some(cert_path), Some(key_path)) = (&args.tls_cert, &args.tls_key) {
        // DoT (Phase 7)
        let dot_tls_config = dot::load_tls_config(cert_path, key_path).map_err(std::io::Error::other)?;
        let dot_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(dot_tls_config));
        let dot_addr = format!("{}:{}", args.bind, args.dot_port);
        let dot_listener = TcpListener::bind(&dot_addr).await?;
        info!(addr = %dot_addr, "resolverd listening (DoT)");
        tasks.push(tokio::spawn(dot::serve_dot(dot_listener, dot_acceptor, handler.clone())));

        // DoH (Phase 8)
        let doh_tls_config = dot::load_tls_config(cert_path, key_path).map_err(std::io::Error::other)?;
        let doh_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(doh_tls_config));
        let doh_addr = format!("{}:{}", args.bind, args.doh_port);
        let doh_listener = TcpListener::bind(&doh_addr).await?;
        info!(addr = %doh_addr, "resolverd listening (DoH)");
        tasks.push(tokio::spawn(doh::serve_doh_tls(doh_listener, doh_acceptor, handler.clone())));

        // DoQ (Phase 9)
        let cert_pem = std::fs::read(cert_path)?;
        let key_pem = std::fs::read(key_path)?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut &cert_pem[..]).collect::<Result<_, _>>().map_err(std::io::Error::other)?;
        let key = rustls_pemfile::private_key(&mut &key_pem[..])
            .map_err(std::io::Error::other)?
            .ok_or_else(|| std::io::Error::other("no private key found"))?;
        let cert = certs.into_iter().next().ok_or_else(|| std::io::Error::other("no certificate found"))?;
        let doq_server_config = doq::build_server_config(cert, key).map_err(std::io::Error::other)?;
        let doq_addr: std::net::SocketAddr = format!("{}:{}", args.bind, args.doq_port).parse().map_err(std::io::Error::other)?;
        let endpoint = quinn::Endpoint::server(doq_server_config, doq_addr)?;
        info!(addr = %doq_addr, "resolverd listening (DoQ)");
        let doq_handler = handler.clone();
        tasks.push(tokio::spawn(async move {
            doq::serve_doq(endpoint, doq_handler).await;
            Ok(())
        }));
    }

    for t in tasks {
        t.await??;
    }
    Ok(())
}
