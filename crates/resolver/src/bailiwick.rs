use dns_wire::{qtype, OwnedName, OwnedRData, OwnedRecord};

/// True if `owner` is `qzone` or a strict subdomain of it — the core
/// bailiwick / zone-membership test (Blueprint Section 3): a resolver must
/// discard any record whose owner name falls outside the zone of
/// authority of the server that returned it.
pub fn is_in_bailiwick(owner: &OwnedName, qzone: &OwnedName) -> bool {
    owner.is_subdomain_of(qzone)
}

/// Filters a set of records from an authoritative response down to only
/// those in-bailiwick for `qzone`, discarding the rest. This is the
/// validation pipeline the blueprint describes: for every record in
/// Answer/Authority/Additional, accept only if the owner name is within
/// (or equal to) the zone the responding server is authoritative for —
/// e.g. a foo.com nameserver's response injecting an additional record for
/// google.com must have that record rejected here.
pub fn filter_bailiwick_zone(records: Vec<OwnedRecord>, qzone: &OwnedName) -> Vec<OwnedRecord> {
    records
        .into_iter()
        .filter(|r| is_in_bailiwick(&r.name, qzone))
        .collect()
}

/// Follows a CNAME-chain-shaped answer set starting at `qname`, returning
/// only the records that are actually part of a legitimate chain from
/// `qname` to a final answer (or to the last CNAME target if the chain
/// isn't fully resolved in this response). This is the practical
/// adaptation of "bailiwick validation" to a context with no
/// server-authority zone to check against — a pure forwarder, which
/// (per the MaginotDNS research in Blueprint Section 11) must not blindly
/// trust every record a forwarding target returns, since an injected,
/// unrelated record could otherwise poison the shared cache.
pub fn extract_answer_chain(answers: &[OwnedRecord], qname: &OwnedName, qtype_wanted: u16) -> Vec<OwnedRecord> {
    let mut chain = Vec::new();
    let mut current = qname.to_lowercase();
    let mut remaining: Vec<&OwnedRecord> = answers.iter().collect();

    loop {
        let Some(pos) = remaining
            .iter()
            .position(|r| r.name.to_lowercase() == current && (r.rtype == qtype_wanted || r.rtype == qtype::CNAME))
        else {
            break;
        };
        let rec = remaining.remove(pos);
        let is_cname = matches!(&rec.rdata, OwnedRData::Cname(_));
        chain.push(rec.clone());
        if is_cname {
            if let OwnedRData::Cname(target) = &rec.rdata {
                current = target.to_lowercase();
                continue;
            }
        }
        // A direct (non-CNAME) answer record for the current target ends
        // the chase.
        break;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::qclass;

    fn a_record(owner: &str) -> OwnedRecord {
        OwnedRecord {
            name: OwnedName::from_ascii(owner).unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([10, 0, 0, 1]),
        }
    }

    #[test]
    fn rejects_out_of_bailiwick_additional_record() {
        let qzone = OwnedName::from_ascii("foo.com").unwrap();
        let records = vec![a_record("www.foo.com"), a_record("google.com")];
        let filtered = filter_bailiwick_zone(records, &qzone);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name.to_ascii_string(), "www.foo.com");
    }

    #[test]
    fn zone_is_considered_in_its_own_bailiwick() {
        let qzone = OwnedName::from_ascii("foo.com").unwrap();
        assert!(is_in_bailiwick(&qzone, &qzone));
    }

    #[test]
    fn answer_chain_follows_cname_and_stops_at_unrelated_record() {
        let qname = OwnedName::from_ascii("www.example.com").unwrap();
        let cname_rec = OwnedRecord {
            name: qname.clone(),
            rtype: qtype::CNAME,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::Cname(OwnedName::from_ascii("edge.cdn.example.net").unwrap()),
        };
        let final_a = a_record("edge.cdn.example.net");
        let injected_unrelated = a_record("attacker.example.org");
        let chain = extract_answer_chain(
            &[cname_rec.clone(), injected_unrelated, final_a.clone()],
            &qname,
            qtype::A,
        );
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], cname_rec);
        assert_eq!(chain[1], final_a);
    }
}
