//! `resolverd`: the recursive DNS resolver daemon.
//!
//! Wires up the async UDP/TCP transport engine (Phase 2) with the real
//! recursive resolution state machine (Phase 3) backed by the concurrent
//! 2Q cache (Phase 5).

mod handler;

use std::sync::Arc;

use clap::Parser;
use dns_cache::SegmentedCache;
use dns_resolver::ResolverContext;
use dns_transport::{tcp::serve_tcp, udp::serve_udp};
use handler::ResolverQueryHandler;
use tokio::net::{TcpListener, UdpSocket};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "resolverd", about = "DNS Detective recursive resolver daemon")]
struct Args {
    /// Address to bind UDP and TCP listeners on.
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,

    /// Port for both UDP and TCP DNS service. Defaults to an unprivileged
    /// port so this can run without root during development; production
    /// deployment configs (deploy/) point this at 53.
    #[arg(long, default_value_t = 15353)]
    port: u16,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let addr = format!("{}:{}", args.bind, args.port);

    let udp_sock = Arc::new(UdpSocket::bind(&addr).await?);
    let tcp_listener = TcpListener::bind(&addr).await?;
    info!(%addr, "resolverd listening (UDP + TCP)");

    let cache = Arc::new(SegmentedCache::new(16, 4096, 256 * 1024 * 1024));
    cache.spawn_sweeper(std::time::Duration::from_secs(5));
    let resolver_ctx = ResolverContext::new(cache);
    let handler: Arc<dyn dns_transport::QueryHandler> = Arc::new(ResolverQueryHandler { ctx: resolver_ctx });

    let udp_task = tokio::spawn(serve_udp(udp_sock, handler.clone()));
    let tcp_task = tokio::spawn(serve_tcp(tcp_listener, handler));

    tokio::select! {
        res = udp_task => { res??; }
        res = tcp_task => { res??; }
    }
    Ok(())
}
