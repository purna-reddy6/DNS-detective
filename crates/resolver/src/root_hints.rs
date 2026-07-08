use std::net::{IpAddr, Ipv4Addr};

use dns_wire::OwnedName;

use crate::context::ResolverContext;
use crate::srtt::{default_srtt, NameserverStats};
use crate::zone_cut::ZoneCut;

/// The 13 root server identities' well-known IPv4 addresses, compiled in
/// as the resolver's "root hints" (Blueprint Section 3: "the resolver
/// begins with a list of hardcoded Root Hints, which are the IP addresses
/// of the 13 root server identities"). These are long-standing public
/// addresses; a production deployment would periodically refresh them
/// from IANA's published root hints file rather than relying solely on a
/// compiled-in list, exactly as `named.root`-consuming resolvers do.
const ROOT_SERVERS_V4: [(&str, Ipv4Addr); 13] = [
    ("a.root-servers.net", Ipv4Addr::new(198, 41, 0, 4)),
    ("b.root-servers.net", Ipv4Addr::new(199, 9, 14, 201)),
    ("c.root-servers.net", Ipv4Addr::new(192, 33, 4, 12)),
    ("d.root-servers.net", Ipv4Addr::new(199, 7, 91, 13)),
    ("e.root-servers.net", Ipv4Addr::new(192, 203, 230, 10)),
    ("f.root-servers.net", Ipv4Addr::new(192, 5, 5, 241)),
    ("g.root-servers.net", Ipv4Addr::new(192, 112, 36, 4)),
    ("h.root-servers.net", Ipv4Addr::new(198, 97, 190, 53)),
    ("i.root-servers.net", Ipv4Addr::new(192, 36, 148, 17)),
    ("j.root-servers.net", Ipv4Addr::new(192, 58, 128, 30)),
    ("k.root-servers.net", Ipv4Addr::new(193, 0, 14, 129)),
    ("l.root-servers.net", Ipv4Addr::new(199, 7, 83, 42)),
    ("m.root-servers.net", Ipv4Addr::new(202, 12, 27, 33)),
];

/// Builds the synthetic zone cut for the root zone (`.`) used as the
/// fallback when no closer cached delegation exists.
pub fn root_zone_cut(ctx: &ResolverContext) -> ZoneCut {
    let servers = ROOT_SERVERS_V4
        .iter()
        .map(|(name, ip)| NameserverStats {
            ip: IpAddr::V4(*ip),
            port: ctx.port_for(name),
            name: OwnedName::from_ascii(name).unwrap(),
            srtt: default_srtt(),
            failures: 0,
        })
        .collect();
    ZoneCut {
        zone: OwnedName::root(),
        servers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_zone_cut_has_all_thirteen_servers() {
        let cache = std::sync::Arc::new(dns_cache::SegmentedCache::new(1, 16, 1024 * 1024));
        let ctx = ResolverContext::new(cache);
        let cut = root_zone_cut(&ctx);
        assert!(cut.zone.is_root());
        assert_eq!(cut.servers.len(), 13);
    }
}
