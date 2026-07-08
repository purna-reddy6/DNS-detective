use async_trait::async_trait;
use dns_wire::{OwnedName, OwnedRData, OwnedRecord};

use crate::dnskey;
use crate::rrsig::{self, RrsigFields};
use crate::trust_anchor::TrustAnchor;

/// A DNSKEY, decoupled from `dns_wire`'s owned-record shape for
/// convenience in this validation-focused API.
#[derive(Debug, Clone)]
pub struct KeyRecord {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl KeyRecord {
    pub fn key_tag(&self) -> u16 {
        dnskey::key_tag_from_fields(self.flags, self.protocol, self.algorithm, &self.public_key)
    }
}

#[derive(Debug, Clone)]
pub struct RrsigInfo {
    pub fields: RrsigFields,
    pub signature: Vec<u8>,
}

/// Injected by the resolver rather than implemented here, avoiding a
/// `dns-dnssec` <-> `dns-resolver` circular crate dependency:
/// `dns-dnssec` defines *how* to validate a chain, but fetching the
/// DNSKEY/DS records themselves is the resolver's cache/query job.
#[async_trait]
pub trait TrustLookup: Send + Sync {
    async fn fetch_dnskey(&self, zone: &OwnedName) -> Option<Vec<KeyRecord>>;
    /// Fetches the DS RRset for `zone` as published in (and signed by)
    /// its *parent*, plus the RRSIG covering it.
    async fn fetch_ds_with_rrsig(&self, zone: &OwnedName) -> Option<(Vec<OwnedRecord>, RrsigInfo)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationState {
    /// The full chain of trust verified up to a configured trust anchor.
    Secure,
    /// No DNSSEC signing exists for this name (an unsigned delegation) —
    /// a deliberate absence of security, not a failure.
    Insecure,
    /// Something in the chain failed to verify.
    Bogus,
    /// Neither proven secure nor conclusively unsigned (walked off the
    /// top of the namespace without ever reaching a trust anchor).
    Indeterminate,
}

fn find_matching_key<'a>(keys: &'a [KeyRecord], rrsig: &RrsigFields) -> Option<&'a KeyRecord> {
    keys.iter().find(|k| k.algorithm == rrsig.algorithm && k.key_tag() == rrsig.key_tag)
}

/// Validates a leaf RRset's RRSIG all the way up to a trust anchor —
/// Blueprint Section 9's six-step algorithm, implemented as a bottom-up
/// iterative loop: verify the current level's signature using a candidate
/// key fetched for that zone, then either stop at a matching trust
/// anchor or fetch the DS record published one level up (whose *own*
/// signature gets verified against the parent's key on the next loop
/// iteration) and continue. A chain only returns `Secure` if every
/// signature from the leaf up to the anchor verifies *and* every key's
/// hash matches the DS published for it at the level above.
pub async fn validate_chain(
    leaf_rrset: &[OwnedRecord],
    leaf_rrsig: &RrsigInfo,
    lookup: &dyn TrustLookup,
    trust_anchors: &[TrustAnchor],
) -> ValidationState {
    let mut zone = leaf_rrsig.fields.signer_name.to_lowercase();
    let mut current_rrset = leaf_rrset.to_vec();
    let mut current_rrsig = leaf_rrsig.clone();

    loop {
        let Some(dnskeys) = lookup.fetch_dnskey(&zone).await else {
            return ValidationState::Bogus;
        };
        let Some(key) = find_matching_key(&dnskeys, &current_rrsig.fields) else {
            return ValidationState::Bogus;
        };
        if rrsig::verify_rrsig(&current_rrset, &current_rrsig.fields, &current_rrsig.signature, key.algorithm, &key.public_key).is_err() {
            return ValidationState::Bogus;
        }

        if let Some(anchor) = trust_anchors.iter().find(|a| a.zone.to_lowercase() == zone) {
            return if anchor.matches_key(&zone, key.flags, key.protocol, key.algorithm, &key.public_key) {
                ValidationState::Secure
            } else {
                ValidationState::Bogus
            };
        }

        let Some(parent) = zone.parent() else {
            return ValidationState::Indeterminate;
        };
        let Some((ds_records, ds_rrsig)) = lookup.fetch_ds_with_rrsig(&zone).await else {
            return ValidationState::Insecure;
        };
        let key_matches_some_ds = ds_records.iter().any(|ds| match &ds.rdata {
            OwnedRData::Ds { digest_type, digest, .. } => {
                crate::ds::ds_matches_key(&zone, key.flags, key.protocol, key.algorithm, &key.public_key, *digest_type, digest)
            }
            _ => false,
        });
        if !key_matches_some_ds {
            return ValidationState::Bogus;
        }

        zone = parent;
        current_rrset = ds_records;
        current_rrsig = ds_rrsig;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::{qclass, qtype, OwnedName};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::collections::HashMap;

    const ALG: u8 = crate::algorithm::algorithm_id::ED25519;

    struct TestZone {
        name: OwnedName,
        signing_key: SigningKey,
        key_record: KeyRecord,
    }

    fn make_zone(name: &str) -> TestZone {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        TestZone {
            name: OwnedName::from_ascii(name).unwrap(),
            key_record: KeyRecord {
                flags: 257,
                protocol: 3,
                algorithm: ALG,
                public_key,
            },
            signing_key,
        }
    }

    fn sign_rrset(zone: &TestZone, rrset: &[OwnedRecord], type_covered: u16) -> RrsigInfo {
        let fields = RrsigFields {
            type_covered,
            algorithm: ALG,
            labels: zone.name.label_count() as u8,
            original_ttl: 300,
            sig_expiration: 2_000_000_000,
            sig_inception: 1_000_000_000,
            key_tag: zone.key_record.key_tag(),
            signer_name: zone.name.clone(),
        };
        let signed_data = rrsig::build_signed_data(&fields, rrset);
        let signature = crate::algorithm::sign_ed25519(&zone.signing_key, &signed_data);
        RrsigInfo { fields, signature }
    }

    fn ds_record_for(child: &TestZone) -> OwnedRecord {
        use sha2::{Digest, Sha256};
        let mut buf = Vec::new();
        let mut owner_buf = Vec::new();
        child.name.to_lowercase().encode(&mut owner_buf);
        buf.extend_from_slice(&owner_buf);
        buf.extend_from_slice(&child.key_record.flags.to_be_bytes());
        buf.push(child.key_record.protocol);
        buf.push(child.key_record.algorithm);
        buf.extend_from_slice(&child.key_record.public_key);
        let digest = Sha256::digest(&buf).to_vec();
        OwnedRecord {
            name: child.name.clone(),
            rtype: qtype::DS,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: OwnedRData::Ds {
                key_tag: child.key_record.key_tag(),
                algorithm: child.key_record.algorithm,
                digest_type: crate::ds::digest_type::SHA256,
                digest,
            },
        }
    }

    struct MockLookup {
        dnskeys: HashMap<String, Vec<KeyRecord>>,
        ds: HashMap<String, (Vec<OwnedRecord>, RrsigInfo)>,
    }

    #[async_trait::async_trait]
    impl TrustLookup for MockLookup {
        async fn fetch_dnskey(&self, zone: &OwnedName) -> Option<Vec<KeyRecord>> {
            self.dnskeys.get(&zone.to_ascii_string().to_ascii_lowercase()).cloned()
        }
        async fn fetch_ds_with_rrsig(&self, zone: &OwnedName) -> Option<(Vec<OwnedRecord>, RrsigInfo)> {
            self.ds.get(&zone.to_ascii_string().to_ascii_lowercase()).cloned()
        }
    }

    /// Builds a fully self-contained, 3-level chain of trust (root -> com
    /// -> example.com), signs everything with freshly generated Ed25519
    /// keys, and validates a leaf A-record answer all the way up to a
    /// synthetic root trust anchor — exercising every step of Blueprint
    /// Section 9's algorithm with no dependency on live DNSSEC data.
    #[tokio::test]
    async fn validates_a_full_three_level_chain_of_trust() {
        let root = make_zone(".");
        let com = make_zone("com");
        let example = make_zone("example.com");

        let ds_com = ds_record_for(&com);
        let ds_com_rrsig = sign_rrset(&root, std::slice::from_ref(&ds_com), qtype::DS);

        let ds_example = ds_record_for(&example);
        let ds_example_rrsig = sign_rrset(&com, std::slice::from_ref(&ds_example), qtype::DS);

        let a_record = OwnedRecord {
            name: OwnedName::from_ascii("www.example.com").unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([203, 0, 113, 5]),
        };
        let a_rrsig = sign_rrset(&example, std::slice::from_ref(&a_record), qtype::A);

        let mut dnskeys = HashMap::new();
        dnskeys.insert(".".to_string(), vec![root.key_record.clone()]);
        dnskeys.insert("com".to_string(), vec![com.key_record.clone()]);
        dnskeys.insert("example.com".to_string(), vec![example.key_record.clone()]);

        let mut ds = HashMap::new();
        ds.insert("com".to_string(), (vec![ds_com], ds_com_rrsig));
        ds.insert("example.com".to_string(), (vec![ds_example], ds_example_rrsig));

        let lookup = MockLookup { dnskeys, ds };

        let trust_anchors = vec![TrustAnchor {
            zone: OwnedName::root(),
            algorithm: ALG,
            digest_type: crate::ds::digest_type::SHA256,
            digest: {
                use sha2::{Digest, Sha256};
                let mut buf = Vec::new();
                let mut owner_buf = Vec::new();
                OwnedName::root().encode(&mut owner_buf);
                buf.extend_from_slice(&owner_buf);
                buf.extend_from_slice(&root.key_record.flags.to_be_bytes());
                buf.push(root.key_record.protocol);
                buf.push(root.key_record.algorithm);
                buf.extend_from_slice(&root.key_record.public_key);
                Sha256::digest(&buf).to_vec()
            },
        }];

        let leaf_rrsig = RrsigInfo {
            fields: a_rrsig.fields.clone(),
            signature: a_rrsig.signature.clone(),
        };
        let state = validate_chain(std::slice::from_ref(&a_record), &leaf_rrsig, &lookup, &trust_anchors).await;
        assert_eq!(state, ValidationState::Secure);
    }

    #[tokio::test]
    async fn a_tampered_leaf_signature_yields_bogus() {
        let root = make_zone(".");
        let example = make_zone("example.com");
        // Skip the "com" hop for this test: point example.com's DS
        // straight at root, simulating a 2-level chain, to keep the
        // corruption test focused on just the leaf signature.
        let ds_example = ds_record_for(&example);
        let ds_example_rrsig = sign_rrset(&root, std::slice::from_ref(&ds_example), qtype::DS);

        let a_record = OwnedRecord {
            name: OwnedName::from_ascii("www.example.com").unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([203, 0, 113, 5]),
        };
        let mut a_rrsig = sign_rrset(&example, std::slice::from_ref(&a_record), qtype::A);
        a_rrsig.signature[0] ^= 0xFF; // corrupt the signature

        let mut dnskeys = HashMap::new();
        dnskeys.insert(".".to_string(), vec![root.key_record.clone()]);
        dnskeys.insert("example.com".to_string(), vec![example.key_record.clone()]);
        let mut ds = HashMap::new();
        ds.insert("example.com".to_string(), (vec![ds_example], ds_example_rrsig));
        let lookup = MockLookup { dnskeys, ds };

        let trust_anchors = vec![TrustAnchor {
            zone: OwnedName::root(),
            algorithm: ALG,
            digest_type: crate::ds::digest_type::SHA256,
            digest: {
                use sha2::{Digest, Sha256};
                let mut buf = Vec::new();
                let mut owner_buf = Vec::new();
                OwnedName::root().encode(&mut owner_buf);
                buf.extend_from_slice(&owner_buf);
                buf.extend_from_slice(&root.key_record.flags.to_be_bytes());
                buf.push(root.key_record.protocol);
                buf.push(root.key_record.algorithm);
                buf.extend_from_slice(&root.key_record.public_key);
                Sha256::digest(&buf).to_vec()
            },
        }];

        let state = validate_chain(std::slice::from_ref(&a_record), &a_rrsig, &lookup, &trust_anchors).await;
        assert_eq!(state, ValidationState::Bogus);
    }

    #[tokio::test]
    async fn missing_ds_at_parent_yields_insecure() {
        let example = make_zone("example.com");
        let a_record = OwnedRecord {
            name: OwnedName::from_ascii("www.example.com").unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([203, 0, 113, 5]),
        };
        let a_rrsig = sign_rrset(&example, std::slice::from_ref(&a_record), qtype::A);

        let mut dnskeys = HashMap::new();
        dnskeys.insert("example.com".to_string(), vec![example.key_record.clone()]);
        let lookup = MockLookup { dnskeys, ds: HashMap::new() };

        let state = validate_chain(std::slice::from_ref(&a_record), &a_rrsig, &lookup, &[]).await;
        assert_eq!(state, ValidationState::Insecure);
    }
}
