use async_trait::async_trait;
use dns_resolver::{resolve, ResolverContext};
use dns_transport::{ClientContext, QueryHandler};
use dns_wire::header::{rcode, Header};
use dns_wire::Message;

/// Adapts the recursive resolution engine (`dns-resolver`) to the
/// transport layer's `QueryHandler` seam, so the same UDP/TCP/DoT/DoH/DoQ
/// listeners built in Phase 2 serve real recursive answers instead of
/// `StubHandler`'s fixed placeholder response.
pub struct ResolverQueryHandler {
    pub ctx: ResolverContext,
}

#[async_trait]
impl QueryHandler for ResolverQueryHandler {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = match Message::decode(&query) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        let Some(question) = msg.questions.first() else {
            let header = Header {
                id: msg.header.id,
                qr: true,
                rd: msg.header.rd,
                ra: true,
                rcode: rcode::FORMERR,
                qdcount: 0,
                ..Default::default()
            };
            let mut out = Vec::new();
            header.encode(&mut out);
            return out;
        };
        let qname = question.qname.to_string();
        let qtype = question.qtype;

        let header_base = Header {
            id: msg.header.id,
            qr: true,
            rd: msg.header.rd,
            ra: true,
            qdcount: 1,
            ..Default::default()
        };

        let mut out = Vec::new();
        match resolve(&self.ctx, &qname, qtype).await {
            Ok(outcome) => {
                let header = Header {
                    rcode: outcome.rcode,
                    ancount: outcome.answers.len() as u16,
                    nscount: outcome.authority.len() as u16,
                    ..header_base
                };
                header.encode(&mut out);
                question.encode(&mut out);
                for r in &outcome.answers {
                    r.encode(&mut out);
                }
                for r in &outcome.authority {
                    r.encode(&mut out);
                }
            }
            Err(_) => {
                let header = Header {
                    rcode: rcode::SERVFAIL,
                    ..header_base
                };
                header.encode(&mut out);
                question.encode(&mut out);
            }
        }
        out
    }
}
