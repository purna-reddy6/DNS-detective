//! End-to-end verification of the iterative resolution state machine
//! (Blueprint Phase 3's stated verification step): three in-process mock
//! authoritative UDP servers standing in for the root, the `.com` TLD, and
//! `foo.com`'s own nameserver are wired together via referrals, and
//! `resolve("www.foo.com", A)` is driven all the way from a synthetic
//! root zone cut down to a final answer, tracing every hop.
//!
//! Real glue records carry only an address, never a port, so production
//! code always contacts every nameserver on port 53. macOS (unlike Linux)
//! doesn't bring up loopback aliases like 127.0.0.2/127.0.0.3 by default,
//! so this test can't differentiate mock servers by loopback address
//! either -- instead all three run on 127.0.0.1 at distinct fixed ports,
//! and `ResolverContext::nameserver_port_overrides` (a test-only escape
//! hatch, always empty in production) maps each mock nameserver's name to
//! its actual port.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dns_cache::{CacheEntry, DnsCache, SegmentedCache};
use dns_resolver::{resolve, ResolverContext};
use dns_transport::{udp::serve_udp, ClientContext, QueryHandler};
use dns_wire::{qclass, qtype, Message, OwnedName, OwnedRData, OwnedRecord, RData, ResourceRecord};
use tokio::net::UdpSocket;

/// Decodes a query into a `'static` `Message` by leaking the (small,
/// test-only) query buffer. This lets response-building code mix freshly
/// constructed `'static` records (`leak_name`, `Name::root()`) with the
/// decoded question without fighting the borrow checker over unifying a
/// query-buffer-scoped lifetime with `'static` data in the same struct.
fn decode_leaked(query: Vec<u8>) -> Message<'static> {
    let leaked: &'static [u8] = Box::leak(query.into_boxed_slice());
    Message::decode(leaked).unwrap()
}

const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
const ROOT_PORT: u16 = 15951;
const COM_PORT: u16 = 15952;
const FOO_PORT: u16 = 15953;

/// Answers every query with an NS+glue referral toward the `.com` TLD
/// mock server, standing in for a root server.
struct MockRoot;

#[async_trait]
impl QueryHandler for MockRoot {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = decode_leaked(query);
        let mut response = msg.clone();
        response.header.qr = true;
        response.header.aa = false;
        // NS record NAME is the zone being delegated ("com"), RDATA is the
        // hostname of a nameserver authoritative for it -- these are
        // deliberately different names (a prior version of this test
        // mixed them up, which manifested as an immediate false-positive
        // loop detection: the "delegated zone" was indistinguishable from
        // the parent zone once both collapsed to the same name).
        response.authority.push(ResourceRecord {
            name: leak_name("com"),
            rtype: qtype::NS,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: RData::Ns(leak_name("a.gtld-servers.test")),
        });
        response.additional.push(ResourceRecord {
            name: leak_name("a.gtld-servers.test"),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: RData::A(LOOPBACK.octets()),
        });
        response.to_bytes()
    }
}

/// Answers every query with an NS+glue referral toward `foo.com`'s
/// authoritative mock server, standing in for the `.com` TLD.
struct MockCom;

#[async_trait]
impl QueryHandler for MockCom {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = decode_leaked(query);
        let mut response = msg.clone();
        response.header.qr = true;
        response.header.aa = false;
        response.authority.push(ResourceRecord {
            name: leak_name("foo.com"),
            rtype: qtype::NS,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: RData::Ns(leak_name("ns1.foo.com")),
        });
        response.additional.push(ResourceRecord {
            name: leak_name("ns1.foo.com"),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: RData::A(LOOPBACK.octets()),
        });
        response.to_bytes()
    }
}

/// Authoritative for `foo.com`: answers `www.foo.com` A queries directly.
struct MockFoo;

#[async_trait]
impl QueryHandler for MockFoo {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = decode_leaked(query);
        let mut response = msg.clone();
        response.header.qr = true;
        response.header.aa = true;
        if let Some(q) = msg.questions.first() {
            if q.qtype == qtype::A {
                response.answers.push(ResourceRecord {
                    name: q.qname.clone(),
                    rtype: qtype::A,
                    rclass: qclass::IN,
                    ttl: 300,
                    rdata: RData::A([203, 0, 113, 42]),
                });
            }
        }
        response.to_bytes()
    }
}

fn leak_name(s: &str) -> dns_wire::Name<'static> {
    let owned = OwnedName::from_ascii(s).unwrap();
    let mut wire = Vec::new();
    owned.encode(&mut wire);
    let leaked: &'static [u8] = Box::leak(wire.into_boxed_slice());
    let mut reader = dns_wire::ByteReader::new(leaked);
    dns_wire::Name::decode(&mut reader).unwrap()
}

async fn bind_mock(port: u16, handler: Arc<dyn QueryHandler>) {
    let sock = Arc::new(UdpSocket::bind((IpAddr::V4(LOOPBACK), port)).await.unwrap());
    tokio::spawn(serve_udp(sock, handler));
}

#[tokio::test]
async fn resolves_www_foo_com_through_a_full_referral_chain() {
    bind_mock(ROOT_PORT, Arc::new(MockRoot)).await;
    bind_mock(COM_PORT, Arc::new(MockCom)).await;
    bind_mock(FOO_PORT, Arc::new(MockFoo)).await;
    // Give the listeners a moment to be ready to accept traffic.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let cache = Arc::new(SegmentedCache::new(4, 256, 16 * 1024 * 1024));

    // Seed a synthetic root zone cut pointing at our mock root server, in
    // place of the real, hardcoded root hints.
    cache
        .insert(
            ".",
            qtype::NS,
            CacheEntry::positive(
                vec![OwnedRecord {
                    name: OwnedName::root(),
                    rtype: qtype::NS,
                    rclass: qclass::IN,
                    ttl: 3600,
                    rdata: OwnedRData::Ns(OwnedName::from_ascii("mock-root.test").unwrap()),
                }],
                Duration::from_secs(3600),
            ),
        )
        .unwrap();
    cache
        .insert(
            "mock-root.test",
            qtype::A,
            CacheEntry::positive(
                vec![OwnedRecord {
                    name: OwnedName::from_ascii("mock-root.test").unwrap(),
                    rtype: qtype::A,
                    rclass: qclass::IN,
                    ttl: 3600,
                    rdata: OwnedRData::A(LOOPBACK.octets()),
                }],
                Duration::from_secs(3600),
            ),
        )
        .unwrap();

    let mut ctx = ResolverContext::new(cache.clone());
    ctx.nameserver_port_overrides = Arc::new(HashMap::from([
        ("mock-root.test".to_string(), ROOT_PORT),
        ("a.gtld-servers.test".to_string(), COM_PORT),
        ("ns1.foo.com".to_string(), FOO_PORT),
    ]));

    let outcome = resolve(&ctx, "www.foo.com", qtype::A).await.unwrap();

    assert_eq!(outcome.rcode, dns_wire::header::rcode::NOERROR);
    assert_eq!(outcome.answers.len(), 1, "expected exactly one final A answer");
    assert_eq!(outcome.answers[0].rdata, OwnedRData::A([203, 0, 113, 42]));

    // Every hop's delegation should now be cached, so a second resolution
    // of the same name is answered straight from cache (verified
    // indirectly: it must still succeed and give the same answer).
    let second = resolve(&ctx, "www.foo.com", qtype::A).await.unwrap();
    assert_eq!(second.answers[0].rdata, OwnedRData::A([203, 0, 113, 42]));

    // And the intermediate zone cuts really were learned and cached along
    // the way, per Blueprint Section 3 step "cache the delegation".
    assert!(cache.get("foo.com", qtype::NS).is_some(), "foo.com delegation should be cached");
    assert!(cache.get("ns1.foo.com", qtype::A).is_some(), "foo.com nameserver glue should be cached");
}
