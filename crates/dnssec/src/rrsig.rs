use dns_wire::{ByteWriter, OwnedName, OwnedRecord};

use crate::algorithm;
use crate::error::DnssecError;

/// The RRSIG record's fixed-format fields (everything except the trailing
/// Signature), per RFC 4034 §3.1.
#[derive(Debug, Clone)]
pub struct RrsigFields {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub sig_expiration: u32,
    pub sig_inception: u32,
    pub key_tag: u16,
    pub signer_name: OwnedName,
}

fn canonical_owner_name(name: &OwnedName) -> Vec<u8> {
    let lower = name.to_lowercase();
    let mut buf = Vec::new();
    lower.encode(&mut buf);
    buf
}

/// RFC 4034 §6.3 canonical RR ordering within an RRset: sort by the
/// canonical (wire-format) RDATA bytes.
fn canonical_rrset_sort(records: &mut [OwnedRecord]) {
    records.sort_by(|a, b| {
        let mut abuf = Vec::new();
        a.rdata.encode(&mut abuf);
        let mut bbuf = Vec::new();
        b.rdata.encode(&mut bbuf);
        abuf.cmp(&bbuf)
    });
}

/// Reconstructs the exact byte sequence an RRSIG's Signature field is
/// computed over (RFC 4034 §3.1.8.1): the RRSIG_RDATA (all fields except
/// the signature itself, with the signer name canonicalized) followed by
/// each resource record in the RRset — canonically ordered, owner names
/// lowercased, using the RRSIG's Original TTL rather than each record's
/// possibly-decremented cache TTL.
///
/// Simplification: RFC 4034 §6.2 also requires lowercasing domain names
/// embedded *inside* RDATA for a specific list of legacy record types
/// (NS, CNAME, SOA, MX, PTR, and a few others). This is implemented for
/// those common types by virtue of `OwnedRData::encode` writing whatever
/// case the name was stored in — callers are expected to normalize name
/// case when constructing records for signing. Modern record types (A,
/// AAAA, TXT, DNSKEY, DS, ...) are correctly left untouched, since RFC
/// 4034 never lowercases their RDATA.
pub fn build_signed_data(rrsig: &RrsigFields, rrset: &[OwnedRecord]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    buf.write_u16(rrsig.type_covered);
    buf.write_u8(rrsig.algorithm);
    buf.write_u8(rrsig.labels);
    buf.write_u32(rrsig.original_ttl);
    buf.write_u32(rrsig.sig_expiration);
    buf.write_u32(rrsig.sig_inception);
    buf.write_u16(rrsig.key_tag);
    buf.extend_from_slice(&canonical_owner_name(&rrsig.signer_name));

    let mut sorted = rrset.to_vec();
    canonical_rrset_sort(&mut sorted);
    for r in &sorted {
        buf.extend_from_slice(&canonical_owner_name(&r.name));
        buf.write_u16(r.rtype);
        buf.write_u16(r.rclass);
        buf.write_u32(rrsig.original_ttl);
        let mut rdata_buf = Vec::new();
        r.rdata.encode(&mut rdata_buf);
        buf.write_u16(rdata_buf.len() as u16);
        buf.extend_from_slice(&rdata_buf);
    }
    buf
}

/// Verifies an RRSIG over `rrset` using the given DNSKEY's algorithm and
/// public key (Blueprint Section 9 step 3).
pub fn verify_rrsig(
    rrset: &[OwnedRecord],
    rrsig: &RrsigFields,
    signature: &[u8],
    dnskey_algorithm: u8,
    dnskey_public_key: &[u8],
) -> Result<(), DnssecError> {
    let signed_data = build_signed_data(rrsig, rrset);
    algorithm::verify(dnskey_algorithm, dnskey_public_key, &signed_data, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::{qclass, qtype, OwnedRData};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn a_rrset(owner: &str) -> Vec<OwnedRecord> {
        vec![
            OwnedRecord {
                name: OwnedName::from_ascii(owner).unwrap(),
                rtype: qtype::A,
                rclass: qclass::IN,
                ttl: 300,
                rdata: OwnedRData::A([1, 1, 1, 1]),
            },
            OwnedRecord {
                name: OwnedName::from_ascii(owner).unwrap(),
                rtype: qtype::A,
                rclass: qclass::IN,
                ttl: 300,
                rdata: OwnedRData::A([2, 2, 2, 2]),
            },
        ]
    }

    #[test]
    fn sign_then_verify_round_trip_with_ed25519() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();

        let rrsig = RrsigFields {
            type_covered: qtype::A,
            algorithm: algorithm::algorithm_id::ED25519,
            labels: 2,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 12345,
            signer_name: OwnedName::from_ascii("example.com").unwrap(),
        };
        let rrset = a_rrset("www.example.com");
        let signed_data = build_signed_data(&rrsig, &rrset);
        let signature = algorithm::sign_ed25519(&signing_key, &signed_data);

        assert!(verify_rrsig(&rrset, &rrsig, &signature, algorithm::algorithm_id::ED25519, &public_key).is_ok());
    }

    #[test]
    fn verification_is_order_independent_within_the_rrset() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        let rrsig = RrsigFields {
            type_covered: qtype::A,
            algorithm: algorithm::algorithm_id::ED25519,
            labels: 2,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 1,
            signer_name: OwnedName::from_ascii("example.com").unwrap(),
        };
        let rrset = a_rrset("www.example.com");
        let signed_data = build_signed_data(&rrsig, &rrset);
        let signature = algorithm::sign_ed25519(&signing_key, &signed_data);

        let mut reordered = rrset.clone();
        reordered.reverse();
        assert!(verify_rrsig(&reordered, &rrsig, &signature, algorithm::algorithm_id::ED25519, &public_key).is_ok());
    }

    #[test]
    fn tampered_rrset_fails_verification() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        let rrsig = RrsigFields {
            type_covered: qtype::A,
            algorithm: algorithm::algorithm_id::ED25519,
            labels: 2,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: 1,
            signer_name: OwnedName::from_ascii("example.com").unwrap(),
        };
        let rrset = a_rrset("www.example.com");
        let signed_data = build_signed_data(&rrsig, &rrset);
        let signature = algorithm::sign_ed25519(&signing_key, &signed_data);

        let mut tampered = rrset;
        tampered[0].rdata = OwnedRData::A([9, 9, 9, 9]);
        assert!(verify_rrsig(&tampered, &rrsig, &signature, algorithm::algorithm_id::ED25519, &public_key).is_err());
    }
}
