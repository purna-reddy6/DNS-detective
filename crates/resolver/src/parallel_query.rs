use std::net::SocketAddr;
use std::time::Duration;

use dns_transport::backoff::{timeout_for_attempt, MAX_RETRY_ATTEMPTS};
use dns_transport::{QueryOptions, UpstreamClient};
use dns_wire::{qclass, OwnedName};
use futures::stream::FuturesUnordered;
use futures::StreamExt;

use crate::error::ResolverError;
use crate::srtt::NameserverStats;

const BASE_TIMEOUT: Duration = Duration::from_millis(500);
/// How many (already SRTT-sorted) servers to query in parallel for a
/// single zone cut — Blueprint Section 3: "the resolver can query
/// multiple authoritative servers in parallel for the same zone cut."
const PARALLEL_FANOUT: usize = 3;

/// Queries up to `PARALLEL_FANOUT` servers for the same zone cut
/// concurrently; the first successful response wins and the rest are
/// dropped (which, since these are plain futures polled inline rather than
/// separately spawned tasks, cancels their outstanding sockets as soon as
/// this function returns).
async fn race_query(
    servers: &[NameserverStats],
    qname: &OwnedName,
    qtype: u16,
    timeout_dur: Duration,
) -> Result<Vec<u8>, ResolverError> {
    if servers.is_empty() {
        return Err(ResolverError::ServerUnreachable);
    }
    let mut futs = FuturesUnordered::new();
    for server in servers.iter().take(PARALLEL_FANOUT) {
        let addr = SocketAddr::new(server.ip, server.port);
        let opts = QueryOptions {
            qname: qname.clone(),
            qtype,
            qclass: qclass::IN,
            recursion_desired: false,
            use_0x20: true,
            edns_udp_payload: Some(4096),
        };
        futs.push(async move { UpstreamClient::query(addr, &opts, timeout_dur).await });
    }
    while let Some(result) = futs.next().await {
        if let Ok(bytes) = result {
            return Ok(bytes);
        }
    }
    Err(ResolverError::ServerUnreachable)
}

/// Retries `race_query` with exponential backoff (`Timeout_i = Base * 2^i
/// + jitter`, capped at `MAX_RETRY_ATTEMPTS`) across the whole set of
/// servers for one zone cut.
pub async fn query_zone_cut_with_retry(
    servers: &[NameserverStats],
    qname: &OwnedName,
    qtype: u16,
) -> Result<Vec<u8>, ResolverError> {
    let mut last_err = ResolverError::ServerUnreachable;
    for attempt in 0..MAX_RETRY_ATTEMPTS {
        // `rand::thread_rng()`'s `ThreadRng` is `!Send`; scoping it to end
        // before the `.await` below (rather than holding one `rng` across
        // the whole retry loop) keeps this function's future `Send`, which
        // `tokio::spawn`-ed callers (the prefetch background refresh)
        // require.
        let timeout_dur = {
            let mut rng = rand::thread_rng();
            timeout_for_attempt(BASE_TIMEOUT, attempt, &mut rng)
        };
        match race_query(servers, qname, qtype, timeout_dur).await {
            Ok(bytes) => return Ok(bytes),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}
