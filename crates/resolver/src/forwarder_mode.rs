use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_cache::{CacheEntry, DnsCache, EntryKind};
use dns_transport::{QueryOptions, UpstreamClient};
use dns_wire::header::rcode;
use dns_wire::{qclass, Message, OwnedName, OwnedRData, OwnedRecord};

use crate::bailiwick;
use crate::error::ResolverError;
use crate::state_machine::ResolveOutcome;

/// A pure-forwarder resolution mode: instead of resolving iteratively from
/// the root, every query is forwarded verbatim to one configured upstream
/// (Blueprint Section 1: "forwarders... forward [queries] to another
/// recursive resolver rather than resolving them iteratively").
///
/// Per the MaginotDNS research (Blueprint Section 11), forwarding
/// implementations historically share a cache with their recursive mode
/// and apply weak or no bailiwick validation on the assumption the
/// downstream resolver already validated the response -- letting an
/// off-path attacker bypass bailiwick protection and poison the shared
/// cache into hijacking delegations. This is mitigated here by (a) giving
/// forwarder mode its own, entirely separate `DnsCache` instance (never
/// the same cache as `ResolverContext`'s recursive-mode cache), and (b)
/// still validating every response's answer records against the queried
/// name via `bailiwick::extract_answer_chain` before caching or returning
/// anything -- an unrelated injected record can never be accepted just
/// because the forwarder returned it in the same packet.
pub struct ForwarderContext {
    pub cache: Arc<dyn DnsCache>,
    pub forwarder: SocketAddr,
    pub timeout: Duration,
}

impl ForwarderContext {
    pub fn new(cache: Arc<dyn DnsCache>, forwarder: SocketAddr) -> Self {
        ForwarderContext {
            cache,
            forwarder,
            timeout: Duration::from_secs(3),
        }
    }
}

pub async fn resolve_via_forwarder(ctx: &ForwarderContext, qname: &str, qtype: u16) -> Result<ResolveOutcome, ResolverError> {
    let target = OwnedName::from_ascii(qname)?.to_lowercase();

    if let Some(cached) = ctx.cache.get(&target.to_ascii_string(), qtype) {
        if !cached.is_expired() {
            return Ok(match cached.kind {
                EntryKind::Positive => ResolveOutcome {
                    rcode: rcode::NOERROR,
                    answers: cached.records,
                    authority: Vec::new(),
                },
                EntryKind::NegativeNxDomain { soa } => ResolveOutcome {
                    rcode: rcode::NXDOMAIN,
                    answers: Vec::new(),
                    authority: vec![soa],
                },
                EntryKind::NegativeNoData { soa } => ResolveOutcome {
                    rcode: rcode::NOERROR,
                    answers: Vec::new(),
                    authority: vec![soa],
                },
            });
        }
    }

    let opts = QueryOptions {
        qname: target.clone(),
        qtype,
        qclass: qclass::IN,
        recursion_desired: true,
        use_0x20: true,
        edns_udp_payload: Some(4096),
    };
    let response_bytes = UpstreamClient::query(ctx.forwarder, &opts, ctx.timeout).await?;
    let msg = Message::decode(&response_bytes)?;

    let owned_answers: Vec<OwnedRecord> = msg.answers.iter().map(OwnedRecord::from).collect();
    let validated = bailiwick::extract_answer_chain(&owned_answers, &target, qtype);

    if !validated.is_empty() {
        let ttl = validated.iter().map(|r| r.ttl).min().unwrap_or(300);
        let _ = ctx
            .cache
            .insert(&target.to_ascii_string(), qtype, CacheEntry::positive(validated.clone(), Duration::from_secs(ttl as u64)));
        return Ok(ResolveOutcome {
            rcode: rcode::NOERROR,
            answers: validated,
            authority: Vec::new(),
        });
    }

    if let Some(soa) = msg.authority.iter().find(|r| r.rtype == dns_wire::qtype::SOA).map(OwnedRecord::from) {
        let (minimum, soa_ttl) = match &soa.rdata {
            OwnedRData::Soa { minimum, .. } => (*minimum, soa.ttl),
            _ => (0, 0),
        };
        let ttl = dns_cache::negative_ttl(minimum, soa_ttl);
        let kind = if msg.header.rcode == rcode::NXDOMAIN {
            EntryKind::NegativeNxDomain { soa: soa.clone() }
        } else {
            EntryKind::NegativeNoData { soa: soa.clone() }
        };
        let _ = ctx.cache.insert(&target.to_ascii_string(), qtype, CacheEntry::negative(kind, ttl));
        return Ok(ResolveOutcome {
            rcode: msg.header.rcode,
            answers: Vec::new(),
            authority: vec![soa],
        });
    }

    Ok(ResolveOutcome {
        rcode: msg.header.rcode,
        answers: Vec::new(),
        authority: Vec::new(),
    })
}
