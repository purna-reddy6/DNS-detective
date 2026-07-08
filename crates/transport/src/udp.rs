use std::sync::Arc;

use dns_wire::Message;
use tokio::net::UdpSocket;
use tracing::warn;

use crate::handler::{ClientContext, QueryHandler, TransportKind};

/// Serves DNS-over-UDP on an already-bound socket: receives datagrams,
/// spawns one task per query (so a slow handler never blocks the receive
/// loop), and enforces the legacy-512-byte / EDNS-negotiated payload limit
/// on the way out by truncating and setting `TC=1` (Blueprint Section 2's
/// packet processing dynamics), matching what the query's own OPT record
/// (if any) declared the client can receive.
pub async fn serve_udp(sock: Arc<UdpSocket>, handler: Arc<dyn QueryHandler>) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65535];
    loop {
        let (len, peer) = sock.recv_from(&mut buf).await?;
        let query = buf[..len].to_vec();
        let handler = handler.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            let max_size = Message::decode(&query)
                .map(|m| m.effective_max_udp_size())
                .unwrap_or(dns_wire::message::LEGACY_MAX_UDP_SIZE);

            let ctx = ClientContext {
                peer,
                transport: TransportKind::Udp,
                is_encrypted: false,
            };
            let mut response = handler.handle(query, ctx).await;
            if response.is_empty() {
                return;
            }
            if response.len() > max_size {
                let truncated = Message::decode(&response)
                    .ok()
                    .map(|msg| msg.truncate_to_fit(max_size).to_bytes());
                if let Some(t) = truncated {
                    response = t;
                }
            }
            if let Err(e) = sock.send_to(&response, peer).await {
                warn!(error = %e, %peer, "failed to send UDP response");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::StubHandler;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    async fn bind_loopback() -> Arc<UdpSocket> {
        Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())
    }

    fn build_query(qname_labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        // header: id, RD=1, qdcount=1
        buf.extend_from_slice(&1234u16.to_be_bytes());
        buf.push(0x01); // RD bit
        buf.push(0x00);
        buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        buf.extend_from_slice(&0u16.to_be_bytes()); // ancount
        buf.extend_from_slice(&0u16.to_be_bytes()); // nscount
        buf.extend_from_slice(&0u16.to_be_bytes()); // arcount
        for l in qname_labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        buf
    }

    #[tokio::test]
    async fn round_trips_a_query_over_udp() {
        let server_sock = bind_loopback().await;
        let server_addr = server_sock.local_addr().unwrap();
        let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(127, 0, 0, 7),
        });
        tokio::spawn(serve_udp(server_sock, handler));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        let query = build_query(&["example", "com"], dns_wire::qtype::A);
        client.send(&query).await.unwrap();

        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .expect("response timed out")
            .unwrap();
        let response = dns_wire::Message::decode(&buf[..n]).unwrap();
        assert!(response.header.qr);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].rdata, dns_wire::RData::A([127, 0, 0, 7]));
    }

    /// A handler that always returns a large number of big TXT records,
    /// used to force the >512-byte truncation path deterministically.
    struct OversizedHandler;

    #[async_trait::async_trait]
    impl QueryHandler for OversizedHandler {
        async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
            let msg = Message::decode(&query).unwrap();
            let mut response = msg.clone();
            response.header.qr = true;
            response.header.aa = true;
            for _ in 0..40u32 {
                let text: &'static [u8] = Box::leak(vec![b'x'; 60].into_boxed_slice());
                let mut strings = smallvec::SmallVec::new();
                strings.push(text);
                response.answers.push(dns_wire::ResourceRecord {
                    name: msg.questions[0].qname.clone(),
                    rtype: dns_wire::qtype::TXT,
                    rclass: dns_wire::qclass::IN,
                    ttl: 300,
                    rdata: dns_wire::RData::Txt(strings),
                });
            }
            response.to_bytes()
        }
    }

    #[tokio::test]
    async fn oversized_response_is_truncated_with_tc_bit_set() {
        let server_sock = bind_loopback().await;
        let server_addr = server_sock.local_addr().unwrap();
        let handler: Arc<dyn QueryHandler> = Arc::new(OversizedHandler);
        tokio::spawn(serve_udp(server_sock, handler));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        let query = build_query(&["big", "example"], dns_wire::qtype::TXT);
        client.send(&query).await.unwrap();

        let mut buf = vec![0u8; 65535];
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .expect("response timed out")
            .unwrap();
        assert!(
            n <= dns_wire::message::LEGACY_MAX_UDP_SIZE,
            "response of {n} bytes exceeds the legacy UDP limit"
        );
        let response = dns_wire::Message::decode(&buf[..n]).unwrap();
        assert!(response.header.tc, "TC bit must be set on a truncated response");
        assert!(
            response.answers.len() < 40,
            "some answers must have been dropped to fit under the limit"
        );
    }

    #[tokio::test]
    async fn many_concurrent_queries_all_complete_cleanly() {
        let server_sock = bind_loopback().await;
        let server_addr = server_sock.local_addr().unwrap();
        let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(10, 0, 0, 1),
        });
        tokio::spawn(serve_udp(server_sock, handler));

        let mut tasks = Vec::new();
        for i in 0..100u16 {
            tasks.push(tokio::spawn(async move {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.connect(server_addr).await.unwrap();
                let mut query = build_query(&["load", "test"], dns_wire::qtype::A);
                query[0..2].copy_from_slice(&i.to_be_bytes());
                client.send(&query).await.unwrap();
                let mut buf = vec![0u8; 512];
                let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
                    .await
                    .expect("response timed out")
                    .unwrap();
                let response = dns_wire::Message::decode(&buf[..n]).unwrap();
                assert_eq!(response.header.id, i);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        // Bounded completion + no panics above is the assertion; the
        // sockets created in each task are dropped (and thus closed)
        // automatically when the task ends, demonstrating clean teardown.
    }
}
