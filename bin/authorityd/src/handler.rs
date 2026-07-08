use std::sync::Arc;

use async_trait::async_trait;
use dns_transport::{ClientContext, QueryHandler};
use dns_wire::header::{rcode, Header};
use dns_wire::{qtype, Message, OwnedName};
use dns_zonedb::{LookupStatus, ZoneBackend};

/// Adapts a `ZoneBackend` to the transport layer's `QueryHandler` seam:
/// looks up the query name authoritatively, sets `AA=1`, and attaches the
/// zone's SOA to the authority section on negative responses (so clients
/// can compute the RFC 2308 negative-caching TTL).
pub struct AuthorityQueryHandler {
    pub backend: Arc<dyn ZoneBackend>,
}

#[async_trait]
impl QueryHandler for AuthorityQueryHandler {
    async fn handle(&self, query: Vec<u8>, _ctx: ClientContext) -> Vec<u8> {
        let msg = match Message::decode(&query) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        let Some(question) = msg.questions.first() else {
            let header = Header {
                id: msg.header.id,
                qr: true,
                rcode: rcode::FORMERR,
                ..Default::default()
            };
            let mut out = Vec::new();
            header.encode(&mut out);
            return out;
        };

        let Ok(qname) = OwnedName::from_ascii(&question.qname.to_string()) else {
            let header = Header {
                id: msg.header.id,
                qr: true,
                rd: msg.header.rd,
                rcode: rcode::FORMERR,
                qdcount: 1,
                ..Default::default()
            };
            let mut out = Vec::new();
            header.encode(&mut out);
            question.encode(&mut out);
            return out;
        };

        let (records, status) = self.backend.find_records(&qname, question.qtype);

        let header_base = Header {
            id: msg.header.id,
            qr: true,
            aa: true,
            rd: msg.header.rd,
            ra: false,
            qdcount: 1,
            ..Default::default()
        };

        let mut out = Vec::new();
        match status {
            LookupStatus::Found | LookupStatus::FoundWildcard => {
                let header = Header {
                    rcode: rcode::NOERROR,
                    ancount: records.len() as u16,
                    ..header_base
                };
                header.encode(&mut out);
                question.encode(&mut out);
                for r in &records {
                    r.encode(&mut out);
                }
            }
            LookupStatus::NoData | LookupStatus::NxDomain => {
                let (soa, _) = self.backend.find_records(self.backend.origin(), qtype::SOA);
                let header = Header {
                    rcode: if status == LookupStatus::NxDomain { rcode::NXDOMAIN } else { rcode::NOERROR },
                    nscount: soa.len() as u16,
                    ..header_base
                };
                header.encode(&mut out);
                question.encode(&mut out);
                for r in &soa {
                    r.encode(&mut out);
                }
            }
        }
        out
    }
}
