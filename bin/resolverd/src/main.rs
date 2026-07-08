//! `resolverd`: the recursive DNS resolver daemon.
//!
//! As of Phase 2, this wires up the async UDP/TCP transport engine with a
//! temporary `StubHandler` so the transport layer itself can be verified
//! end-to-end (`dig` against a running instance). The real recursive
//! resolution engine (Phase 3) replaces `StubHandler` without touching
//! this file's transport wiring.

use std::net::Ipv4Addr;
use std::sync::Arc;

use clap::Parser;
use dns_transport::{tcp::serve_tcp, udp::serve_udp, QueryHandler, StubHandler};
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

    // Phase 2 placeholder: answers every A query with a fixed address so
    // the transport engine can be verified before the real resolver
    // (Phase 3) exists.
    let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
        answer_ip: Ipv4Addr::new(127, 0, 0, 1),
    });

    let udp_task = tokio::spawn(serve_udp(udp_sock, handler.clone()));
    let tcp_task = tokio::spawn(serve_tcp(tcp_listener, handler));

    tokio::select! {
        res = udp_task => { res??; }
        res = tcp_task => { res??; }
    }
    Ok(())
}
