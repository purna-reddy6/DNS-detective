use std::net::{IpAddr, Ipv4Addr};

use dns_wire::{qtype, OwnedName, OwnedRData};

use crate::context::ResolverContext;
use crate::srtt::{default_srtt, NameserverStats};

/// The closest known administrative delegation for a query name: the zone
/// name itself plus the authoritative nameservers (and their addresses)
/// for it. Blueprint Section 3's iterative resolution algorithm walks
/// through a sequence of these, starting from the root hints (or a closer
/// cached delegation) down to the zone authoritative for the query name.
#[derive(Debug, Clone)]
pub struct ZoneCut {
    pub zone: OwnedName,
    pub servers: Vec<NameserverStats>,
}

/// Walks up from `name` toward the root, checking the cache at each
/// ancestor for a cached NS delegation with resolvable glue (A records for
/// at least one of the delegated nameservers), and returns the closest one
/// found (Blueprint Section 3 step 1: "Identify the closest administrative
/// zone cut currently known in the cache"). Returns `None` if nothing
/// closer than the root is cached, in which case the caller falls back to
/// the compiled-in root hints.
///
/// Nameservers without cached glue are simply skipped rather than
/// recursively resolved here — a reasonable simplification for this
/// implementation; a fuller resolver would kick off a nested resolution
/// for the nameserver's own address when no glue is cached.
pub fn find_closest_zone_cut(ctx: &ResolverContext, name: &OwnedName) -> Option<ZoneCut> {
    let cache = ctx.cache.as_ref();
    let mut candidate = name.clone();
    loop {
        if let Some(ns_entry) = cache.get(&candidate.to_ascii_string(), qtype::NS) {
            if !ns_entry.is_expired() && !ns_entry.records.is_empty() {
                let mut servers = Vec::new();
                for ns_rec in &ns_entry.records {
                    if let OwnedRData::Ns(ns_name) = &ns_rec.rdata {
                        if let Some(a_entry) = cache.get(&ns_name.to_ascii_string(), qtype::A) {
                            if !a_entry.is_expired() {
                                for a_rec in &a_entry.records {
                                    if let OwnedRData::A(addr) = &a_rec.rdata {
                                        servers.push(NameserverStats {
                                            ip: IpAddr::V4(Ipv4Addr::from(*addr)),
                                            port: ctx.port_for(&ns_name.to_ascii_string()),
                                            name: ns_name.clone(),
                                            srtt: default_srtt(),
                                            failures: 0,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                if !servers.is_empty() {
                    return Some(ZoneCut {
                        zone: candidate,
                        servers,
                    });
                }
            }
        }
        match candidate.parent() {
            Some(p) => candidate = p,
            None => return None,
        }
    }
}
