use std::net::SocketAddr;
use std::time::Duration;

use dns_wire::{apply_0x20, header::Header, matches_0x20, qtype as wire_qtype, Message, OwnedName};
use rand::Rng;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::error::TransportError;

/// Parameters for an outbound (resolver-to-authoritative, or resolver-to-
/// forwarder) query. This is the client side of the cache-poisoning
/// countermeasures in Blueprint Section 3: source port randomization,
/// transaction ID randomization, and 0x20 case randomization all apply
/// here, on every query this engine sends upstream.
#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub qname: OwnedName,
    pub qtype: u16,
    pub qclass: u16,
    pub recursion_desired: bool,
    pub use_0x20: bool,
    /// If set, an EDNS(0) OPT record advertising this UDP payload size is
    /// attached to the outgoing query (DO flag left unset here; DNSSEC
    /// requests set it explicitly when needed in Phase 6).
    pub edns_udp_payload: Option<u16>,
}

/// The ephemeral source port range mandated by Blueprint Section 3 (rather
/// than the historically common, more guessable fixed port 53).
const EPHEMERAL_PORT_RANGE: std::ops::RangeInclusive<u16> = 49152..=65535;

/// Attempts to bind a UDP socket to a cryptographically-random port drawn
/// from the ephemeral range, retrying on collision before falling back to
/// an OS-assigned ephemeral port. Explicit randomized selection (rather
/// than relying solely on whatever the OS's own ephemeral port allocator
/// does) is what actually gives the ~16 bits of source-port entropy the
/// blueprint calls for.
async fn bind_random_ephemeral(bind_ip: &str) -> std::io::Result<UdpSocket> {
    // Pre-generate all candidate ports before any `.await`: `ThreadRng`'s
    // `Drop` impl (it wraps an `Rc`) would otherwise keep it live across
    // the loop's awaits under NLL, making this function's future `!Send`.
    let candidate_ports: Vec<u16> = {
        let mut rng = rand::thread_rng();
        (0..8).map(|_| rng.gen_range(EPHEMERAL_PORT_RANGE)).collect()
    };
    for port in candidate_ports {
        if let Ok(sock) = UdpSocket::bind(format!("{bind_ip}:{port}")).await {
            return Ok(sock);
        }
    }
    UdpSocket::bind(format!("{bind_ip}:0")).await
}

/// A one-shot outbound DNS client used by the resolver to query
/// authoritative servers (or a configured forwarder). Every call binds a
/// fresh socket (fresh randomized source port) and generates a fresh
/// CSPRNG transaction ID, and validates both plus the 0x20 case echo on
/// the way back before returning the response to the caller.
pub struct UpstreamClient;

impl UpstreamClient {
    pub async fn query(
        server: SocketAddr,
        opts: &QueryOptions,
        timeout_dur: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        // `rand::thread_rng()`'s `ThreadRng` wraps an `Rc`, which has a
        // `Drop` impl -- NLL therefore keeps it live until its *lexical*
        // scope ends (drop order must stay deterministic), not just until
        // its last use. Scoping it to a block that closes before any
        // `.await` below is what actually keeps this function's future
        // `Send`, which callers that `tokio::spawn` it (parallel query
        // racing, the prefetch background refresh) require.
        let (txid, qname_wire) = {
            let mut rng = rand::thread_rng();
            let txid: u16 = rng.gen();
            let mut encoded = Vec::new();
            opts.qname.encode(&mut encoded);
            let encoded = if opts.use_0x20 {
                apply_0x20(&encoded, &mut rng)
            } else {
                encoded
            };
            (txid, encoded)
        };

        let has_edns = opts.edns_udp_payload.is_some();
        let header = Header {
            id: txid,
            rd: opts.recursion_desired,
            qdcount: 1,
            arcount: if has_edns { 1 } else { 0 },
            ..Default::default()
        };

        let mut packet = Vec::with_capacity(64);
        header.encode(&mut packet);
        packet.extend_from_slice(&qname_wire);
        packet.extend_from_slice(&opts.qtype.to_be_bytes());
        packet.extend_from_slice(&opts.qclass.to_be_bytes());
        if let Some(payload) = opts.edns_udp_payload {
            packet.push(0x00); // OPT NAME is always root
            packet.extend_from_slice(&wire_qtype::OPT.to_be_bytes());
            packet.extend_from_slice(&payload.to_be_bytes()); // repurposed CLASS field
            packet.extend_from_slice(&0u32.to_be_bytes()); // repurposed TTL field (ext-rcode/version/DO/Z, all 0)
            packet.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
        }

        let bind_ip = if server.is_ipv4() { "0.0.0.0" } else { "::" };
        let sock = bind_random_ephemeral(bind_ip).await?;
        sock.connect(server).await?;
        sock.send(&packet).await?;

        let mut buf = vec![0u8; 65535];
        let n = timeout(timeout_dur, sock.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout)??;
        buf.truncate(n);

        {
            let msg = Message::decode(&buf)?;
            if msg.header.id != txid {
                return Err(TransportError::ValidationFailed);
            }
            if opts.use_0x20 {
                if let Some(q) = msg.questions.first() {
                    let mut echoed = Vec::new();
                    q.qname.encode(&mut echoed);
                    if !matches_0x20(&qname_wire, &echoed) {
                        return Err(TransportError::ValidationFailed);
                    }
                }
            }
        }

        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::StubHandler;
    use crate::udp::serve_udp;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    #[tokio::test]
    async fn query_round_trips_and_validates_txid_and_case() {
        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server_sock.local_addr().unwrap();
        let handler: Arc<dyn crate::handler::QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(198, 51, 100, 5),
        });
        tokio::spawn(serve_udp(server_sock, handler));

        let opts = QueryOptions {
            qname: OwnedName::from_ascii("www.example.com").unwrap(),
            qtype: dns_wire::qtype::A,
            qclass: dns_wire::qclass::IN,
            recursion_desired: true,
            use_0x20: true,
            edns_udp_payload: Some(4096),
        };
        let response = UpstreamClient::query(server_addr, &opts, Duration::from_secs(2))
            .await
            .unwrap();
        let msg = Message::decode(&response).unwrap();
        assert!(msg.header.qr);
        assert_eq!(msg.answers[0].rdata, dns_wire::RData::A([198, 51, 100, 5]));
    }

    #[tokio::test]
    async fn query_times_out_against_unreachable_server() {
        // Bind then drop a socket to get a port nothing is listening on.
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = probe.local_addr().unwrap();
        drop(probe);

        let opts = QueryOptions {
            qname: OwnedName::from_ascii("example.com").unwrap(),
            qtype: dns_wire::qtype::A,
            qclass: dns_wire::qclass::IN,
            recursion_desired: false,
            use_0x20: false,
            edns_udp_payload: None,
        };
        let result = UpstreamClient::query(dead_addr, &opts, Duration::from_millis(200)).await;
        assert!(matches!(result, Err(TransportError::Timeout) | Err(TransportError::Io(_))));
    }
}
