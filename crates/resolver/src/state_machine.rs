use std::collections::HashSet;
use std::time::Duration;

use dns_cache::{negative_ttl, CacheEntry, EntryKind};
use dns_wire::header::rcode;
use dns_wire::{qtype, Message, OwnedName, OwnedRData, OwnedRecord};

use crate::bailiwick;
use crate::context::ResolverContext;
use crate::error::ResolverError;
use crate::parallel_query::query_zone_cut_with_retry;
use crate::root_hints;
use crate::srtt::sort_by_srtt;
use crate::zone_cut::{find_closest_zone_cut, ZoneCut};

/// Circular-CNAME protection (Blueprint Section 3: "enforce a maximum
/// recursion depth (typically 16) to prevent infinite loops caused by
/// circular CNAME chains").
const MAX_CNAME_DEPTH: u32 = 16;
/// Referral-loop protection independent of the strictly-decreasing zone
/// cut invariant below -- a defense-in-depth bound on how many delegation
/// hops a single query may follow.
const MAX_ZONE_HOPS: u32 = 30;

/// The final result of resolving one client query, after following any
/// CNAME chain to its end (or to a negative/error result).
#[derive(Debug, Clone)]
pub struct ResolveOutcome {
    pub rcode: u8,
    pub answers: Vec<OwnedRecord>,
    pub authority: Vec<OwnedRecord>,
}

/// The result of resolving a single (non-CNAME-chased) name against its
/// authoritative zone, after following any referrals down from the
/// starting zone cut.
enum HopOutcome {
    Answer(Vec<OwnedRecord>),
    Negative { rcode: u8, soa: OwnedRecord },
}

fn find_cname_target(records: &[OwnedRecord], current_target: &OwnedName) -> Option<OwnedName> {
    let current_lower = current_target.to_lowercase();
    records.iter().find_map(|r| match &r.rdata {
        OwnedRData::Cname(target) if r.name.to_lowercase() == current_lower => Some(target.to_lowercase()),
        _ => None,
    })
}

fn cache_answer(ctx: &ResolverContext, target: &OwnedName, qtype: u16, records: &[OwnedRecord]) {
    let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(300);
    let _ = ctx.cache.insert(
        &target.to_ascii_string(),
        qtype,
        CacheEntry::positive(records.to_vec(), Duration::from_secs(ttl as u64)),
    );
}

fn cache_negative(ctx: &ResolverContext, target: &OwnedName, qtype: u16, response_rcode: u8, soa: &OwnedRecord) {
    let (minimum, soa_ttl) = match &soa.rdata {
        OwnedRData::Soa { minimum, .. } => (*minimum, soa.ttl),
        _ => (0, 0),
    };
    let ttl = negative_ttl(minimum, soa_ttl);
    let kind = if response_rcode == rcode::NXDOMAIN {
        EntryKind::NegativeNxDomain { soa: soa.clone() }
    } else {
        EntryKind::NegativeNoData { soa: soa.clone() }
    };
    let _ = ctx.cache.insert(&target.to_ascii_string(), qtype, CacheEntry::negative(kind, ttl));
}

/// Resolves `target`/`qtype` against its authoritative zone: looks up the
/// closest known zone cut (falling back to root hints), then follows
/// referrals -- validating every referral against the bailiwick rules and
/// tracking visited zones to detect loops -- until it reaches an Answer or
/// an authoritative negative (SOA-bearing) response. Does not itself chase
/// CNAME targets; that's the caller's responsibility (`resolve` below, and
/// `refresh_entry` for background prefetch), since a single hop is also
/// exactly what a prefetch refresh needs to redo.
async fn resolve_one_hop(ctx: &ResolverContext, target: &OwnedName, qtype: u16) -> Result<HopOutcome, ResolverError> {
    let mut zone_cut =
        find_closest_zone_cut(ctx, target).unwrap_or_else(|| root_hints::root_zone_cut(ctx));
    let mut visited: HashSet<OwnedName> = HashSet::new();
    let mut hops = 0u32;

    loop {
        hops += 1;
        if hops > MAX_ZONE_HOPS {
            return Err(ResolverError::LoopDetected);
        }
        if !visited.insert(zone_cut.zone.to_lowercase()) {
            return Err(ResolverError::LoopDetected);
        }

        sort_by_srtt(&mut zone_cut.servers);
        let response_bytes = query_zone_cut_with_retry(&zone_cut.servers, target, qtype).await?;
        let msg = Message::decode(&response_bytes)?;
        let qzone = zone_cut.zone.clone();

        let owned_answers: Vec<OwnedRecord> = msg.answers.iter().map(OwnedRecord::from).collect();
        let filtered_answers = bailiwick::filter_bailiwick_zone(owned_answers, &qzone);
        if !filtered_answers.is_empty() {
            return Ok(HopOutcome::Answer(filtered_answers));
        }

        if let Some(soa) = msg.authority.iter().find(|r| r.rtype == qtype::SOA).map(OwnedRecord::from) {
            return Ok(HopOutcome::Negative {
                rcode: msg.header.rcode,
                soa,
            });
        }

        let ns_owned: Vec<OwnedRecord> = msg
            .authority
            .iter()
            .filter(|r| r.rtype == qtype::NS)
            .map(OwnedRecord::from)
            .collect();
        if ns_owned.is_empty() {
            // NOERROR with no answer, no SOA, no NS: an ambiguous empty
            // response. Without an SOA there's no RFC 2308 negative TTL to
            // compute, so this is surfaced as an empty (uncached) answer
            // rather than guessed at.
            return Ok(HopOutcome::Answer(Vec::new()));
        }

        let filtered_ns = bailiwick::filter_bailiwick_zone(ns_owned, &qzone);
        if filtered_ns.is_empty() {
            return Err(ResolverError::ServerUnreachable);
        }
        let new_zone = filtered_ns[0].name.to_lowercase();
        if new_zone == qzone.to_lowercase() {
            return Err(ResolverError::LoopDetected);
        }

        let owned_glue: Vec<OwnedRecord> = msg
            .additional
            .iter()
            .filter(|r| r.rtype == qtype::A)
            .map(OwnedRecord::from)
            .collect();
        let filtered_glue = bailiwick::filter_bailiwick_zone(owned_glue, &qzone);

        let mut servers = Vec::new();
        for ns in &filtered_ns {
            if let OwnedRData::Ns(ns_name) = &ns.rdata {
                for glue in &filtered_glue {
                    if glue.name.to_lowercase() == ns_name.to_lowercase() {
                        if let OwnedRData::A(addr) = &glue.rdata {
                            servers.push(crate::srtt::NameserverStats {
                                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::from(*addr)),
                                port: ctx.port_for(&ns_name.to_ascii_string()),
                                name: ns_name.clone(),
                                srtt: crate::srtt::default_srtt(),
                                failures: 0,
                            });
                        }
                    }
                }
            }
        }

        // Cache the delegation itself so future queries under this zone
        // find a closer zone cut without re-walking from the root.
        let ns_ttl = filtered_ns.iter().map(|r| r.ttl).min().unwrap_or(3600);
        let _ = ctx.cache.insert(
            &new_zone.to_ascii_string(),
            qtype::NS,
            CacheEntry::positive(filtered_ns.clone(), Duration::from_secs(ns_ttl as u64)),
        );
        for glue in &filtered_glue {
            let _ = ctx.cache.insert(
                &glue.name.to_ascii_string(),
                qtype::A,
                CacheEntry::positive(vec![glue.clone()], Duration::from_secs(glue.ttl as u64)),
            );
        }

        if servers.is_empty() {
            // The referral had no usable in-bailiwick glue. A fuller
            // implementation would recursively resolve the nameserver's
            // own address here; this implementation surfaces it as
            // unreachable instead.
            return Err(ResolverError::ServerUnreachable);
        }
        zone_cut = ZoneCut {
            zone: new_zone,
            servers,
        };
    }
}

/// Re-resolves a single (name, qtype) pair and refreshes the cache, used
/// by the prefetch path (Blueprint Section 3/6: serve the still-valid
/// cached answer immediately, but kick off a background refresh once
/// remaining TTL drops under the configured threshold). Deliberately
/// bypasses the cache-hit shortcut in `resolve` -- calling `resolve`
/// itself here would just find the same not-yet-expired entry and return
/// immediately without ever reaching the network.
pub async fn refresh_entry(ctx: &ResolverContext, target: &OwnedName, qtype: u16) {
    match resolve_one_hop(ctx, target, qtype).await {
        Ok(HopOutcome::Answer(records)) if !records.is_empty() => cache_answer(ctx, target, qtype, &records),
        Ok(HopOutcome::Negative { rcode: rc, soa }) => cache_negative(ctx, target, qtype, rc, &soa),
        _ => {} // best-effort: leave the stale entry in place until it actually expires
    }
}

/// The resolver's main entry point (Blueprint Section 3/6 `resolve`
/// pseudocode): checks the cache, consults (or builds) a zone cut, follows
/// referrals to an authoritative answer, chases any CNAME chain up to
/// `MAX_CNAME_DEPTH` hops, and populates the cache with everything learned
/// along the way.
pub async fn resolve(ctx: &ResolverContext, qname: &str, qtype: u16) -> Result<ResolveOutcome, ResolverError> {
    let mut current_target = OwnedName::from_ascii(qname)?.to_lowercase();
    let mut recursion_depth = 0u32;
    let mut collected_chain: Vec<OwnedRecord> = Vec::new();

    loop {
        if recursion_depth > MAX_CNAME_DEPTH {
            return Err(ResolverError::MaxRecursionExceeded);
        }

        if let Some(cached) = ctx.cache.get(&current_target.to_ascii_string(), qtype) {
            if !cached.is_expired() {
                if crate::prefetch::should_prefetch(cached.remaining_ttl_ratio(), ctx.prefetch_threshold_percent) {
                    let ctx2 = ctx.clone();
                    let target2 = current_target.clone();
                    tokio::spawn(async move {
                        refresh_entry(&ctx2, &target2, qtype).await;
                    });
                }
                match cached.kind {
                    EntryKind::Positive => {
                        if let Some(cname_target) = find_cname_target(&cached.records, &current_target) {
                            collected_chain.extend(cached.records);
                            current_target = cname_target;
                            recursion_depth += 1;
                            continue;
                        }
                        collected_chain.extend(cached.records);
                        return Ok(ResolveOutcome {
                            rcode: rcode::NOERROR,
                            answers: collected_chain,
                            authority: Vec::new(),
                        });
                    }
                    EntryKind::NegativeNxDomain { soa } => {
                        return Ok(ResolveOutcome {
                            rcode: rcode::NXDOMAIN,
                            answers: collected_chain,
                            authority: vec![soa],
                        });
                    }
                    EntryKind::NegativeNoData { soa } => {
                        return Ok(ResolveOutcome {
                            rcode: rcode::NOERROR,
                            answers: collected_chain,
                            authority: vec![soa],
                        });
                    }
                }
            }
        }

        match resolve_one_hop(ctx, &current_target, qtype).await? {
            HopOutcome::Answer(records) => {
                if !records.is_empty() {
                    cache_answer(ctx, &current_target, qtype, &records);
                }
                if let Some(cname_target) = find_cname_target(&records, &current_target) {
                    collected_chain.extend(records);
                    current_target = cname_target;
                    recursion_depth += 1;
                    continue;
                }
                collected_chain.extend(records);
                return Ok(ResolveOutcome {
                    rcode: rcode::NOERROR,
                    answers: collected_chain,
                    authority: Vec::new(),
                });
            }
            HopOutcome::Negative { rcode: rc, soa } => {
                cache_negative(ctx, &current_target, qtype, rc, &soa);
                return Ok(ResolveOutcome {
                    rcode: rc,
                    answers: collected_chain,
                    authority: vec![soa],
                });
            }
        }
    }
}
