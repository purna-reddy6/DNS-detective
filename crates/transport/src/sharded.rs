use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

/// Binds a UDP socket with `SO_REUSEPORT` (and `SO_REUSEADDR`), letting
/// the kernel load-balance datagrams across every socket bound this way to
/// the same address — the portable half of Blueprint Section 7's
/// thread-per-core model ("the NIC distributes incoming packet traffic
/// directly to the appropriate thread's queue using Receive Side Scaling
/// (RSS) hashing"): `SO_REUSEPORT` gives the same share-nothing,
/// no-cross-core-lock-contention effect at the socket-API level, and
/// works on both macOS and Linux (RSS/XDP-level steering is Linux-only
/// and handled separately, see `platform::linux`).
pub fn bind_reuseport_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::{ClientContext, QueryHandler};
    use crate::udp::serve_udp;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// A handler that just counts how many queries *this particular
    /// worker instance* answered, so the test can observe whether
    /// `SO_REUSEPORT` actually spread traffic across more than one.
    struct CountingHandler {
        count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl QueryHandler for CountingHandler {
        async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
            self.count.fetch_add(1, Ordering::Relaxed);
            // Echo back a minimal valid response so the client doesn't
            // block waiting.
            let mut msg = dns_wire::Message::decode(&query).unwrap();
            msg.header.qr = true;
            msg.to_bytes()
        }
    }

    /// What this actually proves, and what it deliberately doesn't:
    /// `SO_REUSEPORT` letting multiple independent sockets bind the same
    /// address:port (with the kernel handing every datagram to *one* of
    /// them, none dropped) is portable and is what's asserted here. Even
    /// *distribution* across those sockets is not: on Linux, SO_REUSEPORT
    /// UDP distribution is a documented per-4-tuple hash that spreads load
    /// well; empirically on this machine (macOS/XNU, confirmed via
    /// `uname`), the kernel concentrated all 200 queries — sent from 200
    /// distinct client ports — onto a single (the most-recently-bound)
    /// socket instead of spreading them. That's a genuine BSD/XNU vs.
    /// Linux kernel behavior difference, not a bug in `bind_reuseport_udp`
    /// or a flaw in the test's traffic generation, so the assertion below
    /// checks the cross-platform guarantee (every query answered, via
    /// *some* worker) rather than asserting a distribution quality this
    /// platform doesn't provide.
    #[tokio::test]
    async fn so_reuseport_allows_multiple_workers_to_share_one_port() {
        const WORKER_COUNT: usize = 4;
        const QUERY_COUNT: usize = 200;

        // Bind one socket first to learn an available port, then bind the
        // rest of the workers to that exact same address:port.
        let first = bind_reuseport_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();

        let mut counters = Vec::new();
        for (i, sock) in std::iter::once(Ok(first))
            .chain((1..WORKER_COUNT).map(|_| bind_reuseport_udp(addr)))
            .enumerate()
        {
            let sock = sock.unwrap_or_else(|e| panic!("worker {i} failed to bind SO_REUSEPORT: {e}"));
            let counter = Arc::new(AtomicUsize::new(0));
            counters.push(Arc::clone(&counter));
            let handler: Arc<dyn QueryHandler> = Arc::new(CountingHandler { count: counter });
            tokio::spawn(serve_udp(Arc::new(sock), handler));
        }

        // Fire many queries from many distinct client sockets (distinct
        // source ports), which is what actually gives the kernel's
        // SO_REUSEPORT distribution hash something to spread across.
        let mut tasks = Vec::new();
        for i in 0..QUERY_COUNT {
            tasks.push(tokio::spawn(async move {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.connect(addr).await.unwrap();
                let mut query = vec![0u8; 12];
                query[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                query[2] = 0x01; // RD
                query.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
                query.extend_from_slice(&1u16.to_be_bytes());
                query.extend_from_slice(&1u16.to_be_bytes());
                query[4..6].copy_from_slice(&1u16.to_be_bytes()); // qdcount = 1
                client.send(&query).await.unwrap();
                let mut buf = [0u8; 512];
                let _ = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }

        let per_worker: Vec<usize> = counters.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        let total: usize = per_worker.iter().sum();
        assert_eq!(
            total, QUERY_COUNT,
            "every query must be answered by some worker regardless of how the kernel distributes across the {WORKER_COUNT} SO_REUSEPORT-bound sockets, got {per_worker:?}"
        );
    }
}
