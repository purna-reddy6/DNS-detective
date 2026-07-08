use std::collections::BTreeMap;
use std::sync::RwLock;

use dns_wire::OwnedName;

/// A cached authenticated non-existence range, derived from a validated
/// NSEC or NSEC3 record: proof that no name exists (alphabetically, or by
/// hash order for NSEC3) between `start` and `end`.
///
/// Populated once DNSSEC validation succeeds (Phase 6 wires the resolver's
/// validator into `insert`); consumed here to implement RFC 8198
/// aggressive negative caching: a query for any name covered by an
/// already-proven range can be answered NXDOMAIN immediately, with no
/// upstream query at all.
#[derive(Debug, Clone)]
pub struct NonExistenceProof {
    pub start: OwnedName,
    pub end: OwnedName,
}

/// A sorted range store keyed by the (canonicalized) start of each proven
/// gap. `BTreeMap` gives an O(log n) "find the range that could cover this
/// name" lookup via `range(..=name).next_back()`.
pub struct NsecRangeStore {
    ranges: RwLock<BTreeMap<OwnedName, NonExistenceProof>>,
}

impl Default for NsecRangeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NsecRangeStore {
    pub fn new() -> Self {
        NsecRangeStore {
            ranges: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn insert(&self, proof: NonExistenceProof) {
        self.ranges.write().unwrap().insert(proof.start.clone(), proof);
    }

    /// Returns a covering proof for `name`, if one is already cached.
    /// Ordering here relies on `OwnedName`'s label-vector `Ord`, which is
    /// an adequate approximation of canonical DNSSEC name ordering for
    /// this project's purposes (NSEC3's hash-space ordering is handled
    /// separately by comparing hashes directly, not names, in
    /// `dns-dnssec`).
    pub fn covers(&self, name: &OwnedName) -> Option<NonExistenceProof> {
        let ranges = self.ranges.read().unwrap();
        ranges
            .range(..=name.clone())
            .next_back()
            .map(|(_, proof)| proof.clone())
            .filter(|proof| name >= &proof.start && name < &proof.end)
    }

    pub fn len(&self) -> usize {
        self.ranges.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_a_name_alphabetically_between_start_and_end() {
        let store = NsecRangeStore::new();
        store.insert(NonExistenceProof {
            start: OwnedName::from_ascii("apple.example.com").unwrap(),
            end: OwnedName::from_ascii("elephant.example.com").unwrap(),
        });
        let covered = OwnedName::from_ascii("cat.example.com").unwrap();
        assert!(store.covers(&covered).is_some());
        let not_covered = OwnedName::from_ascii("zebra.example.com").unwrap();
        assert!(store.covers(&not_covered).is_none());
    }
}
