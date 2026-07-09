use std::sync::Arc;

use async_trait::async_trait;
use dns_transport::{ClientContext, QueryHandler};
use dns_wire::header::{opcode, rcode, Header};
use dns_wire::{qclass, qtype, Message, OwnedName, OwnedRecord};
use dns_zonedb::{LookupStatus, ZoneBackend, ZoneChange};
use tracing::info;

use crate::primary::notify_secondaries;
use crate::state::AuthorityState;

/// Adapts a `ZoneBackend` (plus the replication state in `AuthorityState`)
/// to the transport layer's `QueryHandler` seam: ordinary lookups get an
/// authoritative answer; `NOTIFY`/`AXFR`/`IXFR`/`UPDATE` get the
/// replication behaviors from Blueprint Section 4 / Phase 11.
pub struct AuthorityQueryHandler {
    pub state: Arc<AuthorityState>,
}

fn encode_header_and_question(header: &Header, question: &dns_wire::Question, extra: &[OwnedRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    header.encode(&mut out);
    question.encode(&mut out);
    for r in extra {
        r.encode(&mut out);
    }
    out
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

        // NOTIFY (Blueprint Section 4): a primary telling us a zone
        // changed. Acknowledge it and wake up any secondary polling loop
        // waiting on this instance so it re-checks immediately.
        if msg.header.opcode == opcode::NOTIFY {
            self.state.notify_received.notify_waiters();
            info!(zone = %question.qname, "received NOTIFY");
            let header = Header {
                id: msg.header.id,
                qr: true,
                aa: true,
                opcode: opcode::NOTIFY,
                rcode: rcode::NOERROR,
                qdcount: 1,
                ..Default::default()
            };
            return encode_header_and_question(&header, question, &[]);
        }

        // RFC 2136 UPDATE: records in the "Update" section (this
        // project's `Message::authority`, matching the same wire slot)
        // are applied as adds (class IN) or deletes (class NONE).
        // Simplification, documented: no TSIG verification is wired in
        // here (see `dns_zonedb::dynamic_update`'s own scope note), and
        // only per-RR delete/add is supported, not whole-RRset delete via
        // class ANY.
        if msg.header.opcode == opcode::UPDATE {
            let zone = OwnedName::from_ascii(&question.qname.to_string()).unwrap_or_else(|_| self.state.backend.origin().clone());
            let changes: Vec<ZoneChange> = msg
                .authority
                .iter()
                .filter_map(|r| {
                    if r.rclass == qclass::NONE {
                        Some(ZoneChange {
                            delete: true,
                            record: OwnedRecord::from(r),
                        })
                    } else if r.rclass == qclass::IN {
                        Some(ZoneChange {
                            delete: false,
                            record: OwnedRecord::from(r),
                        })
                    } else {
                        None
                    }
                })
                .collect();

            let old_serial = self
                .state
                .backend
                .find_records(&zone, qtype::SOA)
                .0
                .first()
                .and_then(|r| match &r.rdata {
                    dns_wire::OwnedRData::Soa { serial, .. } => Some(*serial),
                    _ => None,
                })
                .unwrap_or(0);

            let header = match self.state.backend.apply_changes(changes.clone()) {
                Ok(new_serial) => {
                    self.state.ixfr_history.lock().record(old_serial, new_serial, changes);
                    info!(zone = %zone, new_serial, "applied dynamic update");
                    let targets = self.state.notify_targets.clone();
                    let zone_for_notify = zone.clone();
                    tokio::spawn(async move {
                        notify_secondaries(&targets, &zone_for_notify).await;
                    });
                    Header {
                        id: msg.header.id,
                        qr: true,
                        aa: true,
                        opcode: opcode::UPDATE,
                        rcode: rcode::NOERROR,
                        qdcount: 1,
                        ..Default::default()
                    }
                }
                Err(_) => Header {
                    id: msg.header.id,
                    qr: true,
                    opcode: opcode::UPDATE,
                    rcode: rcode::SERVFAIL,
                    qdcount: 1,
                    ..Default::default()
                },
            };
            return encode_header_and_question(&header, question, &[]);
        }

        // AXFR / IXFR (Blueprint Phase 11).
        if question.qtype == qtype::AXFR || question.qtype == qtype::IXFR {
            let records = if question.qtype == qtype::IXFR {
                // RFC 1995 request format: the requester's current serial
                // travels in the Authority section as an SOA record.
                let requester_serial = msg.authority.first().and_then(|r| match &r.rdata {
                    dns_wire::RData::Soa { serial, .. } => Some(*serial),
                    _ => None,
                });
                match requester_serial.and_then(|s| self.state.ixfr_history.lock().deltas_since(s)) {
                    Some(deltas) if !deltas.is_empty() => {
                        let (current_soa, _) = self.state.backend.find_records(self.state.backend.origin(), qtype::SOA);
                        current_soa.first().map(|soa| dns_zonedb::produce_ixfr(soa.clone(), &deltas)).unwrap_or_default()
                    }
                    _ => dns_zonedb::produce_axfr(self.state.backend.as_ref()),
                }
            } else {
                dns_zonedb::produce_axfr(self.state.backend.as_ref())
            };

            let header = Header {
                id: msg.header.id,
                qr: true,
                aa: true,
                qdcount: 1,
                ancount: records.len() as u16,
                ..Default::default()
            };
            return encode_header_and_question(&header, question, &records);
        }

        // Ordinary authoritative lookup.
        let Ok(qname) = OwnedName::from_ascii(&question.qname.to_string()) else {
            let header = Header {
                id: msg.header.id,
                qr: true,
                rd: msg.header.rd,
                rcode: rcode::FORMERR,
                qdcount: 1,
                ..Default::default()
            };
            return encode_header_and_question(&header, question, &[]);
        };
        let (records, status) = self.state.backend.find_records(&qname, question.qtype);
        let header_base = Header {
            id: msg.header.id,
            qr: true,
            aa: true,
            rd: msg.header.rd,
            ra: false,
            qdcount: 1,
            ..Default::default()
        };
        match status {
            LookupStatus::Found | LookupStatus::FoundWildcard => {
                let header = Header {
                    rcode: rcode::NOERROR,
                    ancount: records.len() as u16,
                    ..header_base
                };
                encode_header_and_question(&header, question, &records)
            }
            LookupStatus::NoData | LookupStatus::NxDomain => {
                let (soa, _) = self.state.backend.find_records(self.state.backend.origin(), qtype::SOA);
                let header = Header {
                    rcode: if status == LookupStatus::NxDomain { rcode::NXDOMAIN } else { rcode::NOERROR },
                    nscount: soa.len() as u16,
                    ..header_base
                };
                encode_header_and_question(&header, question, &soa)
            }
        }
    }
}
