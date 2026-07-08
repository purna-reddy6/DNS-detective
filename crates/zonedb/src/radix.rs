use std::collections::HashMap;

use dns_wire::{qtype, OwnedName, OwnedRData, OwnedRecord};

/// One node in the trie, keyed by a single (lowercased) DNS label.
#[derive(Debug, Clone, Default)]
struct Node {
    children: HashMap<Vec<u8>, Node>,
    rrsets: HashMap<u16, Vec<OwnedRecord>>,
}

/// A hand-rolled compact trie keyed by *reversed* DNS labels (Blueprint
/// Section 15 Phase 4: "an embedded Radix tree"). For `www.foo.com`, the
/// trie is walked `root -> "com" -> "foo" -> "www"` — indexing by reversed
/// labels clusters every name under a common suffix together, which is
/// exactly the access pattern zone lookups need (exact match, wildcard
/// fallback at an ancestor, closest-enclosing delegation).
///
/// A generic trie/radix crate wasn't used here: DNS-specific semantics
/// (wildcard synthesis, per-owner RRset grouping, zone-cut lookups) don't
/// map cleanly onto a plain string trie's API, and this domain logic is
/// worth owning directly.
#[derive(Debug, Clone, Default)]
pub struct RadixDb {
    root: Node,
}

fn labels_reversed(name: &OwnedName) -> Vec<Vec<u8>> {
    let mut labels: Vec<Vec<u8>> = name.0.iter().map(|l| l.to_ascii_lowercase()).collect();
    labels.reverse();
    labels
}

impl RadixDb {
    pub fn new() -> Self {
        RadixDb::default()
    }

    pub fn from_records(records: Vec<OwnedRecord>) -> Self {
        let mut db = Self::new();
        for r in records {
            db.insert(r);
        }
        db
    }

    pub fn insert(&mut self, record: OwnedRecord) {
        let path = labels_reversed(&record.name);
        let mut node = &mut self.root;
        for label in &path {
            node = node.children.entry(label.clone()).or_default();
        }
        node.rrsets.entry(record.rtype).or_default().push(record);
    }

    /// Removes a record exactly matching `record` (name, type, and RDATA)
    /// from its RRset -- used by dynamic update (RFC 2136) deletes.
    pub fn remove(&mut self, record: &OwnedRecord) {
        let path = labels_reversed(&record.name);
        let mut node = &mut self.root;
        for label in &path {
            match node.children.get_mut(label) {
                Some(n) => node = n,
                None => return,
            }
        }
        if let Some(set) = node.rrsets.get_mut(&record.rtype) {
            set.retain(|r| r.rdata != record.rdata);
        }
    }

    fn find_node(&self, name: &OwnedName) -> Option<&Node> {
        let path = labels_reversed(name);
        let mut node = &self.root;
        for label in &path {
            node = node.children.get(label)?;
        }
        Some(node)
    }

    pub fn find_records(&self, name: &OwnedName, rtype: u16) -> Vec<OwnedRecord> {
        let Some(node) = self.find_node(name) else {
            return Vec::new();
        };
        if rtype == qtype::ANY {
            node.rrsets.values().flatten().cloned().collect()
        } else {
            node.rrsets.get(&rtype).cloned().unwrap_or_default()
        }
    }

    pub fn exists(&self, name: &OwnedName) -> bool {
        self.find_node(name).is_some()
    }

    /// Finds records for `name`/`rtype`, falling back to wildcard
    /// synthesis (a `*.parent` owner) at the closest ancestor that has one
    /// if `name` itself doesn't exist in the trie at all (RFC 1035 §4.3.3:
    /// wildcards only apply when the exact name is absent, never to fill
    /// in a missing RRset on a name that does exist). Returns the matching
    /// records (re-owned to `name` if synthesized from a wildcard) and
    /// whether synthesis occurred.
    pub fn find_with_wildcard(&self, name: &OwnedName, rtype: u16) -> (Vec<OwnedRecord>, bool) {
        if self.exists(name) {
            return (self.find_records(name, rtype), false);
        }
        let mut candidate = name.clone();
        while let Some(parent) = candidate.parent() {
            let mut wildcard_labels = vec![b"*".to_vec()];
            wildcard_labels.extend(parent.0.iter().cloned());
            let wildcard_name = OwnedName(wildcard_labels);
            if let Some(node) = self.find_node(&wildcard_name) {
                let synthesized = if rtype == qtype::ANY {
                    node.rrsets.values().flatten().cloned().collect::<Vec<_>>()
                } else {
                    node.rrsets.get(&rtype).cloned().unwrap_or_default()
                };
                let re_owned: Vec<OwnedRecord> = synthesized
                    .into_iter()
                    .map(|mut r| {
                        r.name = name.clone();
                        r
                    })
                    .collect();
                return (re_owned, true);
            }
            candidate = parent;
        }
        (Vec::new(), false)
    }

    /// Walks from `name` up toward the root looking for the closest
    /// *strict ancestor* with NS records -- a delegation point for a
    /// sub-zone hosted within this same database. Returns `None` if no
    /// such delegation exists above `name`.
    pub fn find_closest_delegation(&self, name: &OwnedName) -> Option<(OwnedName, Vec<OwnedRecord>)> {
        let mut candidate = name.parent()?;
        loop {
            let ns = self.find_records(&candidate, qtype::NS);
            if !ns.is_empty() {
                return Some((candidate, ns));
            }
            candidate = candidate.parent()?;
        }
    }

    /// Increments the SOA serial at `origin` and returns the new value.
    /// Used after applying a dynamic update (Blueprint Section 4: "the
    /// engine... increments the zone's serial number").
    pub fn bump_soa_serial(&mut self, origin: &OwnedName) -> u32 {
        let path = labels_reversed(origin);
        let mut node = &mut self.root;
        for label in &path {
            node = node.children.entry(label.clone()).or_default();
        }
        if let Some(set) = node.rrsets.get_mut(&qtype::SOA) {
            if let Some(soa) = set.first_mut() {
                if let OwnedRData::Soa { serial, .. } = &mut soa.rdata {
                    *serial = serial.wrapping_add(1);
                    return *serial;
                }
            }
        }
        0
    }

    /// Enumerates every record in the database (used to build AXFR
    /// responses). Order is unspecified beyond "SOA-relative position is
    /// the caller's responsibility" -- `xfr::produce_axfr` handles putting
    /// the SOA first and last.
    pub fn all_records(&self) -> Vec<OwnedRecord> {
        let mut out = Vec::new();
        Self::collect(&self.root, &mut out);
        out
    }

    fn collect(node: &Node, out: &mut Vec<OwnedRecord>) {
        for set in node.rrsets.values() {
            out.extend(set.iter().cloned());
        }
        for child in node.children.values() {
            Self::collect(child, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::qclass;

    fn a_record(owner: &str, addr: [u8; 4]) -> OwnedRecord {
        OwnedRecord {
            name: OwnedName::from_ascii(owner).unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A(addr),
        }
    }

    #[test]
    fn exact_match_lookup() {
        let db = RadixDb::from_records(vec![a_record("www.example.com", [1, 2, 3, 4])]);
        let name = OwnedName::from_ascii("www.example.com").unwrap();
        let records = db.find_records(&name, qtype::A);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rdata, OwnedRData::A([1, 2, 3, 4]));
    }

    #[test]
    fn case_insensitive_lookup() {
        let db = RadixDb::from_records(vec![a_record("WWW.Example.COM", [1, 1, 1, 1])]);
        let name = OwnedName::from_ascii("www.example.com").unwrap();
        assert_eq!(db.find_records(&name, qtype::A).len(), 1);
    }

    #[test]
    fn wildcard_synthesis_reowns_to_queried_name() {
        let db = RadixDb::from_records(vec![a_record("*.example.com", [9, 9, 9, 9])]);
        let queried = OwnedName::from_ascii("anything.example.com").unwrap();
        let (records, was_wildcard) = db.find_with_wildcard(&queried, qtype::A);
        assert!(was_wildcard);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, queried);
    }

    #[test]
    fn wildcard_does_not_apply_when_exact_name_exists_with_no_data() {
        // example.com exists (has an NS record) but has no MX -- must be
        // NODATA, not fall through to a wildcard, per RFC 1035 §4.3.3.
        let mut db = RadixDb::from_records(vec![OwnedRecord {
            name: OwnedName::from_ascii("sub.example.com").unwrap(),
            rtype: qtype::NS,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::Ns(OwnedName::from_ascii("ns1.example.com").unwrap()),
        }]);
        db.insert(a_record("*.example.com", [5, 5, 5, 5]));
        let queried = OwnedName::from_ascii("sub.example.com").unwrap();
        let (records, was_wildcard) = db.find_with_wildcard(&queried, qtype::MX);
        assert!(records.is_empty());
        assert!(!was_wildcard);
    }

    #[test]
    fn remove_deletes_only_the_matching_rdata() {
        let mut db = RadixDb::from_records(vec![a_record("host.example.com", [1, 1, 1, 1]), a_record("host.example.com", [2, 2, 2, 2])]);
        db.remove(&a_record("host.example.com", [1, 1, 1, 1]));
        let name = OwnedName::from_ascii("host.example.com").unwrap();
        let remaining = db.find_records(&name, qtype::A);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].rdata, OwnedRData::A([2, 2, 2, 2]));
    }

    #[test]
    fn bump_soa_serial_increments_and_persists() {
        let mut db = RadixDb::from_records(vec![OwnedRecord {
            name: OwnedName::from_ascii("example.com").unwrap(),
            rtype: qtype::SOA,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: OwnedRData::Soa {
                mname: OwnedName::from_ascii("ns1.example.com").unwrap(),
                rname: OwnedName::from_ascii("admin.example.com").unwrap(),
                serial: 100,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 3600,
            },
        }]);
        let origin = OwnedName::from_ascii("example.com").unwrap();
        let new_serial = db.bump_soa_serial(&origin);
        assert_eq!(new_serial, 101);
    }

    #[test]
    fn find_closest_delegation_finds_strict_ancestor_only() {
        let mut db = RadixDb::new();
        db.insert(OwnedRecord {
            name: OwnedName::from_ascii("sub.example.com").unwrap(),
            rtype: qtype::NS,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::Ns(OwnedName::from_ascii("ns1.sub.example.com").unwrap()),
        });
        let deep = OwnedName::from_ascii("deep.sub.example.com").unwrap();
        let (zone, _) = db.find_closest_delegation(&deep).unwrap();
        assert_eq!(zone.to_ascii_string(), "sub.example.com");

        // Querying the delegation point itself must not "find itself".
        let at_delegation = OwnedName::from_ascii("sub.example.com").unwrap();
        assert!(db.find_closest_delegation(&at_delegation).is_none());
    }
}
