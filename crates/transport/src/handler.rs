use std::net::{Ipv4Addr, SocketAddr};

use async_trait::async_trait;
use dns_wire::{header::rcode, qclass, qtype, Message, RData, ResourceRecord};

/// Which listener accepted a query. Handlers can use this to apply
/// transport-specific policy (e.g. requiring encryption for certain
/// zones), though none of the built-in handlers in this codebase do yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

#[derive(Debug, Clone, Copy)]
pub struct ClientContext {
    pub peer: SocketAddr,
    pub transport: TransportKind,
    pub is_encrypted: bool,
}

/// The seam that decouples the network transport engine from whatever
/// produces answers (recursive resolver, authoritative zone lookup, or —
/// for Phase 2's own verification, before either exists — the stub
/// handler below). This generalizes the blueprint's backend-trait
/// decoupling intent (Section 5) to the transport layer: every listener
/// (UDP/TCP/DoT/DoH/DoQ) is written once against this trait and is
/// completely agnostic to what answers queries.
///
/// Query and response are raw wire bytes rather than a borrowed
/// `dns_wire::Message`, deliberately: a borrowed message can't cross the
/// `.await` points a real handler needs (cache lookups, upstream queries)
/// without fighting the borrow checker over the buffer's lifetime, and an
/// owned-message wrapper type would just be a less direct way of saying
/// "owned bytes, decoded on demand" — which is what implementations do
/// internally anyway via `Message::decode`.
#[async_trait]
pub trait QueryHandler: Send + Sync + 'static {
    async fn handle(&self, query: Vec<u8>, ctx: ClientContext) -> Vec<u8>;
}

/// A minimal placeholder handler used only to prove the transport engine
/// itself works end-to-end (Phase 2's verification step) before the real
/// recursive resolver (Phase 3) and authoritative backend (Phase 4) exist.
/// It answers every `A` query with a fixed address and NXDOMAINs
/// everything else. `resolverd`'s `main.rs` wires this in temporarily and
/// is expected to be replaced once the real resolver lands.
pub struct StubHandler {
    pub answer_ip: Ipv4Addr,
}

#[async_trait]
impl QueryHandler for StubHandler {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = match Message::decode(&query) {
            Ok(m) => m,
            Err(_) => return Vec::new(), // malformed beyond a parseable header: drop silently
        };

        let mut response = msg.clone();
        response.header.qr = true;
        response.header.aa = false;
        response.header.ra = true;
        response.header.tc = false;
        response.answers.clear();
        response.authority.clear();

        if let Some(q) = msg.questions.first() {
            if q.qtype == qtype::A {
                response.header.rcode = rcode::NOERROR;
                response.answers.push(ResourceRecord {
                    name: q.qname.clone(),
                    rtype: qtype::A,
                    rclass: qclass::IN,
                    ttl: 300,
                    rdata: RData::A(self.answer_ip.octets()),
                });
            } else {
                response.header.rcode = rcode::NXDOMAIN;
            }
        } else {
            response.header.rcode = rcode::FORMERR;
        }

        response.to_bytes()
    }
}
