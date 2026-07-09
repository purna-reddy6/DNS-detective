//! `authorityd`: the authoritative DNS server daemon.
//!
//! Loads a zone file into a `MemoryZoneBackend` and serves it
//! authoritatively over UDP and TCP, with SIGHUP-triggered atomic
//! reload (Phase 4), NOTIFY/AXFR/IXFR primary-secondary replication
//! (Phase 11), and Prometheus metrics (Phase 10).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use authorityd_lib::handler::AuthorityQueryHandler;
use authorityd_lib::secondary::{self, SecondaryConfig};
use authorityd_lib::state::AuthorityState;
use clap::Parser;
use dns_transport::{tcp::serve_tcp, udp::serve_udp};
use dns_wire::OwnedName;
use dns_zonedb::{MemoryZoneBackend, ZoneBackend};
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

    /// Path to an RFC 1035 zone file for `origin`. Only meaningful for a
    /// primary; a secondary starts with an empty zone and populates it
    /// entirely via transfer from `--secondary-of`.
    #[arg(long)]
    zone_file: Option<String>,

    /// Comma-separated list of secondary addresses to NOTIFY whenever
    /// this instance (acting as a primary) applies a dynamic update.
    #[arg(long, value_delimiter = ',')]
    notify: Vec<SocketAddr>,

    /// Run as a secondary of the given primary address instead of loading
    /// `--zone-file` directly: bootstraps via AXFR, then polls/NOTIFY-
    /// reacts to stay in sync.
    #[arg(long)]
    secondary_of: Option<SocketAddr>,

    /// Secondary refresh polling interval, in seconds.
    #[arg(long, default_value_t = 10)]
    refresh_secs: u64,

    #[arg(long, default_value_t = 9154)]
    metrics_port: u16,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    dns_telemetry::init_tracing();
    let args = Args::parse();
    let addr = format!("{}:{}", args.bind, args.port);

    let origin = OwnedName::from_ascii(&args.origin).map_err(|e| std::io::Error::other(format!("invalid origin: {e}")))?;
    let backend = Arc::new(MemoryZoneBackend::new(origin.clone()));

    if let Some(zone_file) = &args.zone_file {
        backend
            .load_zone_file(zone_file)
            .map_err(|e| std::io::Error::other(format!("failed to load zone file {zone_file}: {e}")))?;
        info!(zone_file, records = backend.all_records().len(), "zone loaded");
    }

    let metrics_handle = dns_telemetry::install_recorder();
    let metrics_addr = format!("{}:{}", args.bind, args.metrics_port);
    let metrics_listener = TcpListener::bind(&metrics_addr).await?;
    info!(addr = %metrics_addr, "authorityd listening (metrics)");
    tokio::spawn(dns_telemetry::serve_metrics(metrics_listener, metrics_handle));

    let udp_sock = Arc::new(UdpSocket::bind(&addr).await?);
    let tcp_listener = TcpListener::bind(&addr).await?;
    info!(%addr, "authorityd listening (UDP + TCP)");

    // Non-blocking, atomic zone reload on SIGHUP (Blueprint Section 4(c)).
    #[cfg(unix)]
    if let Some(zone_file) = args.zone_file.clone() {
        let reload_backend = Arc::clone(&backend);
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

    let state = Arc::new(AuthorityState::new(Arc::clone(&backend), args.notify.clone()));

    if let Some(primary_addr) = args.secondary_of {
        let secondary_state = Arc::clone(&state);
        let config = SecondaryConfig {
            primary: primary_addr,
            zone: origin,
            refresh_interval: Duration::from_secs(args.refresh_secs),
        };
        info!(primary = %primary_addr, "authorityd running as secondary");
        tokio::spawn(secondary::run_secondary_loop(secondary_state, config));
    }

    let handler: Arc<dyn dns_transport::QueryHandler> = Arc::new(AuthorityQueryHandler { state });

    let udp_task = tokio::spawn(serve_udp(udp_sock, handler.clone()));
    let tcp_task = tokio::spawn(serve_tcp(tcp_listener, handler));

    tokio::select! {
        res = udp_task => { res??; }
        res = tcp_task => { res??; }
    }
    Ok(())
}
