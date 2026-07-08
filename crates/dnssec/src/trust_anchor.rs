use dns_wire::OwnedName;

/// A configured, out-of-band-trusted key digest for a zone — normally
/// just the root, per Blueprint Section 9's "verify the Root Zone's KSK
/// using the resolver's hardcoded, cryptographically verified Trust
/// Anchor."
///
/// Deliberately *not* shipping a compiled-in default (e.g. IANA's current
/// root KSK digest): hardcoding real-world root key material from memory,
/// without a way to verify it against an authoritative source in this
/// environment, risks silently baking in a wrong or stale value — which
/// would be a worse security bug than simply requiring it to come from
/// configuration (Blueprint Section 18's `dnssec.trust_anchors` YAML
/// list, wired up alongside `dns-config` in a later milestone). Every
/// test in this crate supplies its own freshly-generated synthetic trust
/// anchor instead of relying on a baked-in value.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub zone: OwnedName,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl TrustAnchor {
    pub fn matches_key(&self, zone: &OwnedName, flags: u16, protocol: u8, algorithm: u8, public_key: &[u8]) -> bool {
        if algorithm != self.algorithm {
            return false;
        }
        crate::ds::ds_matches_key(zone, flags, protocol, algorithm, public_key, self.digest_type, &self.digest)
    }
}
