//! `authorityd`: the authoritative DNS server daemon.
//!
//! As of Phase 4, loads a zone file into a `MemoryZoneBackend` and serves
//! it authoritatively over UDP and TCP (reusing the Phase 2 transport
//! engine). Dynamic updates, zone transfer serving, and DNSSEC signing are
//! wired in during Phases 6 and 11.

mod handler;

use std::sync::Arc;

use clap::Parser;
use dns_transport::{tcp::serve_tcp, udp::serve_udp};
use dns_wire::OwnedName;
use dns_zonedb::{MemoryZoneBackend, ZoneBackend};
use handler::AuthorityQueryHandler;
use tokio::net::{TcpListener, UdpSocket};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "authorityd", about = "DNS Detective authoritative server daemon")]
struct Args {
    /// Address to bind UDP and TCP listeners on.
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,

    /// Port for both UDP and TCP DNS service. Unprivileged by default;
    /// production deployment configs (deploy/) point this at 53.
    #[arg(long, default_value_t = 15354)]
    port: u16,

    /// Zone origin, e.g. "example.com".
    #[arg(long)]
    origin: String,

    /// Path to an RFC 1035 zone file for `origin`.
    #[arg(long)]
    zone_file: String,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let addr = format!("{}:{}", args.bind, args.port);

    let origin = OwnedName::from_ascii(&args.origin).map_err(|e| std::io::Error::other(format!("invalid origin: {e}")))?;
    let backend = Arc::new(MemoryZoneBackend::new(origin));
    backend
        .load_zone_file(&args.zone_file)
        .map_err(|e| std::io::Error::other(format!("failed to load zone file {}: {e}", args.zone_file)))?;
    info!(zone_file = %args.zone_file, records = backend.all_records().len(), "zone loaded");

    let udp_sock = Arc::new(UdpSocket::bind(&addr).await?);
    let tcp_listener = TcpListener::bind(&addr).await?;
    info!(%addr, "authorityd listening (UDP + TCP)");

    // Non-blocking, atomic zone reload on SIGHUP (Blueprint Section 4(c)):
    // parsing runs on a blocking-pool thread so it never stalls the
    // runtime driving in-flight UDP/TCP queries, and `ZoneBackend::
    // load_zone_file` only ever *replaces* the underlying `ArcSwap`
    // pointer once the new zone has been fully parsed -- existing
    // connections and any query already in flight keep being served by
    // the old (still perfectly valid) database until that swap completes.
    #[cfg(unix)]
    {
        let reload_backend = Arc::clone(&backend);
        let zone_file = args.zone_file.clone();
        tokio::spawn(async move {
            let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else {
                return;
            };
            loop {
                sighup.recv().await;
                let backend = Arc::clone(&reload_backend);
                let path = zone_file.clone();
                let result = tokio::task::spawn_blocking(move || backend.load_zone_file(&path)).await;
                match result {
                    Ok(Ok(())) => info!(records = reload_backend.all_records().len(), "zone reloaded on SIGHUP"),
                    Ok(Err(e)) => tracing::warn!(error = %e, "zone reload failed, keeping previous version"),
                    Err(e) => tracing::warn!(error = %e, "zone reload task panicked"),
                }
            }
        });
    }

    let handler: Arc<dyn dns_transport::QueryHandler> = Arc::new(AuthorityQueryHandler { backend });

    let udp_task = tokio::spawn(serve_udp(udp_sock, handler.clone()));
    let tcp_task = tokio::spawn(serve_tcp(tcp_listener, handler));

    tokio::select! {
        res = udp_task => { res??; }
        res = tcp_task => { res??; }
    }
    Ok(())
}
