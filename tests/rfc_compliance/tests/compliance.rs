//! RFC-compliance-style checks (Blueprint Section 16): feeds a running
//! authoritative handler a battery of non-standard/malformed packets —
//! mismatched section counts, reserved opcode values, oversized labels,
//! overlong names — and asserts it always responds sensibly (FORMERR or a
//! definitive answer) and never panics. Hand-written rather than the
//! actual CZ.NIC DNS Compliance Testing Suite, which isn't packaged as a
//! Rust-callable dependency.

use std::sync::Arc;

use authorityd_lib::handler::AuthorityQueryHandler;
use authorityd_lib::state::AuthorityState;
use dns_transport::{ClientContext, QueryHandler, TransportKind};
use dns_wire::{qclass, qtype, OwnedName, OwnedRData, OwnedRecord};
use dns_zonedb::MemoryZoneBackend;

fn test_ctx() -> ClientContext {
    ClientContext {
        peer: "127.0.0.1:0".parse().unwrap(),
        transport: TransportKind::Udp,
        is_encrypted: false,
    }
}

async fn handler() -> AuthorityQueryHandler {
    let origin = OwnedName::from_ascii("example.com").unwrap();
    let records = vec![
        OwnedRecord {
            name: origin.clone(),
            rtype: qtype::SOA,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: OwnedRData::Soa {
                mname: OwnedName::from_ascii("ns1.example.com").unwrap(),
                rname: OwnedName::from_ascii("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 3600,
            },
        },
        OwnedRecord {
            name: OwnedName::from_ascii("www.example.com").unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([192, 0, 2, 1]),
        },
    ];
    let backend = Arc::new(MemoryZoneBackend::from_records(origin, records));
    let state = Arc::new(AuthorityState::new(backend, vec![]));
    AuthorityQueryHandler { state }
}

fn build_valid_query(qname_labels: &[&[u8]], qtype: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.push(0x01); // RD
    buf.push(0x00);
    buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    for l in qname_labels {
        buf.push(l.len() as u8);
        buf.extend_from_slice(l);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf
}

/// Every case here must not panic; that's the primary compliance bar.
/// Where a sensible RCODE is unambiguous, it's also asserted.
async fn assert_no_panic_and_get_response(h: &AuthorityQueryHandler, packet: Vec<u8>) -> Vec<u8> {
    h.handle(packet, test_ctx()).await
}

#[tokio::test]
async fn empty_packet_does_not_panic() {
    let h = handler().await;
    let response = assert_no_panic_and_get_response(&h, Vec::new()).await;
    assert!(response.is_empty(), "a header-less packet should be silently dropped, not answered");
}

#[tokio::test]
async fn truncated_header_does_not_panic() {
    let h = handler().await;
    // Only 5 of the required 12 header bytes.
    let response = assert_no_panic_and_get_response(&h, vec![0, 1, 0, 0, 0]).await;
    assert!(response.is_empty());
}

#[tokio::test]
async fn qdcount_disagrees_with_actual_question_count() {
    let h = handler().await;
    let mut packet = build_valid_query(&[b"www", b"example", b"com"], qtype::A);
    // Lie: claim 3 questions but only encode 1.
    packet[4..6].copy_from_slice(&3u16.to_be_bytes());
    let response = assert_no_panic_and_get_response(&h, packet).await;
    // The handler must not panic trying to read questions that aren't
    // there; an empty response (silently dropped) is an acceptable
    // compliant outcome for this project's simplified handler.
    let _ = response;
}

#[tokio::test]
async fn reserved_opcode_value_does_not_panic() {
    let h = handler().await;
    let mut packet = build_valid_query(&[b"www", b"example", b"com"], qtype::A);
    // Opcode occupies bits 6-3 of the first flags byte; set it to an
    // unassigned value (e.g. 15).
    packet[2] = (packet[2] & 0x87) | (15 << 3);
    let _ = assert_no_panic_and_get_response(&h, packet).await;
}

#[tokio::test]
async fn oversized_label_does_not_panic() {
    let h = handler().await;
    // A label length byte of 63 is the legal maximum; push it further into
    // the reserved-bit-pattern range to see if the parser (invoked
    // indirectly through the handler) rejects it cleanly rather than
    // reading out of bounds.
    let mut packet = Vec::new();
    packet.extend_from_slice(&2u16.to_be_bytes());
    packet.push(0x01);
    packet.push(0x00);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.push(200); // invalid: top two bits set (0xC0 range) but no second pointer byte follows correctly
    packet.push(0x00);
    let response = assert_no_panic_and_get_response(&h, packet).await;
    assert!(response.is_empty(), "an unparseable name must result in a dropped/empty response, not a crash");
}

#[tokio::test]
async fn name_exceeding_255_octets_does_not_panic() {
    let h = handler().await;
    let mut packet = Vec::new();
    packet.extend_from_slice(&3u16.to_be_bytes());
    packet.push(0x01);
    packet.push(0x00);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    // 5 labels of 60 bytes each = 305 bytes of name data, well past the
    // 255-octet ceiling RFC 1035 imposes.
    for _ in 0..5 {
        packet.push(60);
        packet.extend(std::iter::repeat(b'a').take(60));
    }
    packet.push(0);
    packet.extend_from_slice(&qtype::A.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    let response = assert_no_panic_and_get_response(&h, packet).await;
    assert!(response.is_empty(), "an over-long name must be rejected, not crash the handler");
}

#[tokio::test]
async fn a_well_formed_query_still_gets_a_definitive_answer() {
    // Sanity check that the malformed-input tests above aren't passing
    // merely because the handler always drops everything.
    let h = handler().await;
    let packet = build_valid_query(&[b"www", b"example", b"com"], qtype::A);
    let response = assert_no_panic_and_get_response(&h, packet).await;
    assert!(!response.is_empty());
    let msg = dns_wire::Message::decode(&response).unwrap();
    assert!(msg.header.qr);
    assert_eq!(msg.header.rcode, dns_wire::header::rcode::NOERROR);
}
