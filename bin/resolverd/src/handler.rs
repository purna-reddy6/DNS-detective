use std::time::Instant;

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

fn rcode_name(code: u8) -> &'static str {
    match code {
        rcode::NOERROR => "NOERROR",
        rcode::FORMERR => "FORMERR",
        rcode::SERVFAIL => "SERVFAIL",
        rcode::NXDOMAIN => "NXDOMAIN",
        rcode::NOTIMP => "NOTIMP",
        rcode::REFUSED => "REFUSED",
        _ => "OTHER",
    }
}

fn transport_name(kind: dns_transport::TransportKind) -> &'static str {
    use dns_transport::TransportKind::*;
    match kind {
        Udp => "udp",
        Tcp => "tcp",
        Dot => "dot",
        Doh => "doh",
        Doq => "doq",
    }
}

#[async_trait]
impl QueryHandler for ResolverQueryHandler {
    async fn handle(&self, query: Vec<u8>, ctx: ClientContext) -> Vec<u8> {
        let started = Instant::now();
        let transport = transport_name(ctx.transport);

        let msg = match Message::decode(&query) {
            Ok(m) => m,
            Err(_) => {
                dns_telemetry::record_error("codec_error");
                return Vec::new();
            }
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
            dns_telemetry::record_query(transport, rcode_name(rcode::FORMERR), started.elapsed());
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
        let response_rcode;
        match resolve(&self.ctx, &qname, qtype).await {
            Ok(outcome) => {
                response_rcode = outcome.rcode;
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
            Err(e) => {
                response_rcode = rcode::SERVFAIL;
                dns_telemetry::record_error(match e {
                    dns_resolver::ResolverError::MaxRecursionExceeded => "max_recursion",
                    dns_resolver::ResolverError::ServerUnreachable => "server_unreachable",
                    dns_resolver::ResolverError::LoopDetected => "loop_detected",
                    dns_resolver::ResolverError::Codec(_) => "codec_error",
                    dns_resolver::ResolverError::Transport(_) => "transport_error",
                    dns_resolver::ResolverError::Cache(_) => "cache_error",
                });
                let header = Header {
                    rcode: rcode::SERVFAIL,
                    ..header_base
                };
                header.encode(&mut out);
                question.encode(&mut out);
            }
        }
        dns_telemetry::record_query(transport, rcode_name(response_rcode), started.elapsed());
        out
    }
}
