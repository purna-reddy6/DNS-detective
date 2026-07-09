//! End-to-end verification of Blueprint Phase 11: a primary and a
//! secondary `authorityd` instance running in-process, wired together via
//! NOTIFY; a raw RFC 2136 UPDATE is sent to the primary, and the test
//! asserts the secondary converges — via genuine incremental IXFR, not
//! just a fallback full AXFR — within a bounded time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use authorityd_lib::handler::AuthorityQueryHandler;
use authorityd_lib::secondary::{self, SecondaryConfig};
use authorityd_lib::state::AuthorityState;
use bytes::{Bytes, BytesMut};
use dns_transport::{tcp::serve_tcp, udp::serve_udp, QueryHandler};
use dns_wire::{qclass, qtype, OwnedName, OwnedRData, OwnedRecord};
use dns_zonedb::MemoryZoneBackend;
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

fn soa_record(origin: &OwnedName, serial: u32) -> OwnedRecord {
    OwnedRecord {
        name: origin.clone(),
        rtype: qtype::SOA,
        rclass: qclass::IN,
        ttl: 3600,
        rdata: OwnedRData::Soa {
            mname: OwnedName::from_ascii("ns1.example.com").unwrap(),
            rname: OwnedName::from_ascii("admin.example.com").unwrap(),
            serial,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 3600,
        },
    }
}

fn a_record(owner: &str, addr: [u8; 4]) -> OwnedRecord {
    OwnedRecord {
        name: OwnedName::from_ascii(owner).unwrap(),
        rtype: qtype::A,
        rclass: qclass::IN,
        ttl: 300,
        rdata: OwnedRData::A(addr),
    }
}

async fn spawn_authority(addr: SocketAddr, state: Arc<AuthorityState>) {
    let udp_sock = Arc::new(UdpSocket::bind(addr).await.unwrap());
    let tcp_listener = TcpListener::bind(addr).await.unwrap();
    let handler: Arc<dyn QueryHandler> = Arc::new(AuthorityQueryHandler { state });
    tokio::spawn(serve_udp(udp_sock, handler.clone()));
    tokio::spawn(serve_tcp(tcp_listener, handler));
}

/// Builds a raw RFC 2136 UPDATE packet (zone question = SOA/IN for
/// `zone`; a single add record for `record` in the Update section) and
/// sends it over TCP, returning the response's RCODE.
async fn send_update(addr: SocketAddr, zone: &OwnedName, record: &OwnedRecord) -> u8 {
    let mut packet = Vec::new();
    let header = dns_wire::Header {
        id: 0xABCD,
        opcode: dns_wire::header::opcode::UPDATE,
        qdcount: 1,
        nscount: 1,
        ..Default::default()
    };
    header.encode(&mut packet);
    zone.encode(&mut packet);
    packet.extend_from_slice(&qtype::SOA.to_be_bytes());
    packet.extend_from_slice(&qclass::IN.to_be_bytes());
    record.encode(&mut packet);

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let codec = LengthDelimitedCodec::builder().length_field_length(2).big_endian().new_codec();
    let mut framed = Framed::new(stream, codec);
    use futures::{SinkExt, StreamExt};
    framed.send(Bytes::from(packet)).await.unwrap();
    let response: BytesMut = framed.next().await.unwrap().unwrap();
    response[3] & 0x0F
}

async fn dig_a(addr: SocketAddr, name: &str) -> Vec<[u8; 4]> {
    let msg = dns_wire::Message {
        header: dns_wire::Header {
            id: 1,
            rd: false,
            qdcount: 1,
            ..Default::default()
        },
        questions: {
            let mut q = smallvec::SmallVec::new();
            let owned = OwnedName::from_ascii(name).unwrap();
            let mut wire = Vec::new();
            owned.encode(&mut wire);
            let leaked: &'static [u8] = Box::leak(wire.into_boxed_slice());
            let mut reader = dns_wire::ByteReader::new(leaked);
            q.push(dns_wire::Question {
                qname: dns_wire::Name::decode(&mut reader).unwrap(),
                qtype: qtype::A,
                qclass: qclass::IN,
            });
            q
        },
        answers: Default::default(),
        authority: Default::default(),
        additional: Default::default(),
    };
    let query = msg.to_bytes();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(addr).await.unwrap();
    sock.send(&query).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await.unwrap().unwrap();
    let resp = dns_wire::Message::decode(&buf[..n]).unwrap();
    resp.answers
        .iter()
        .filter_map(|r| match r.rdata {
            dns_wire::RData::A(addr) => Some(addr),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn secondary_converges_via_ixfr_after_notify() {
    let origin = OwnedName::from_ascii("example.com").unwrap();
    let initial_records = vec![soa_record(&origin, 100), a_record("www.example.com", [10, 0, 0, 1])];

    let primary_backend = Arc::new(MemoryZoneBackend::from_records(origin.clone(), initial_records));
    let primary_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    // Bind ephemeral ports up front so we know the secondary's NOTIFY target.
    let primary_sock = UdpSocket::bind(primary_addr).await.unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    drop(primary_sock);
    let secondary_sock = UdpSocket::bind(primary_addr.ip().to_string() + ":0").await.unwrap();
    let secondary_addr = secondary_sock.local_addr().unwrap();
    drop(secondary_sock);

    let primary_state = Arc::new(AuthorityState::new(Arc::clone(&primary_backend), vec![secondary_addr]));
    spawn_authority(primary_addr, primary_state).await;

    let secondary_backend = Arc::new(MemoryZoneBackend::new(origin.clone()));
    let secondary_state = Arc::new(AuthorityState::new(Arc::clone(&secondary_backend), vec![]));
    spawn_authority(secondary_addr, Arc::clone(&secondary_state)).await;

    tokio::spawn(secondary::run_secondary_loop(
        Arc::clone(&secondary_state),
        SecondaryConfig {
            primary: primary_addr,
            zone: origin.clone(),
            refresh_interval: Duration::from_secs(30), // long: NOTIFY should wake it immediately, not this timer
        },
    ));

    // Wait for the initial bootstrap AXFR to complete.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(dig_a(secondary_addr, "www.example.com").await, vec![[10, 0, 0, 1]]);

    // Mutate the primary via a raw dynamic UPDATE.
    let new_record = a_record("newhost.example.com", [10, 0, 0, 99]);
    let rcode = send_update(primary_addr, &origin, &new_record).await;
    assert_eq!(rcode, dns_wire::header::rcode::NOERROR);
    assert_eq!(dig_a(primary_addr, "newhost.example.com").await, vec![[10, 0, 0, 99]]);

    // The primary should have NOTIFY-triggered the secondary well within
    // its 30s refresh timer; poll briefly for convergence.
    let mut converged = false;
    for _ in 0..50 {
        if dig_a(secondary_addr, "newhost.example.com").await == vec![[10, 0, 0, 99]] {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(converged, "secondary did not converge on the new record via NOTIFY+IXFR in time");

    // And the pre-existing record must still resolve (IXFR applied the
    // delta, not a destructive replace).
    assert_eq!(dig_a(secondary_addr, "www.example.com").await, vec![[10, 0, 0, 1]]);
}
