use dns_wire::OwnedName;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub mod digest_type {
    pub const SHA1: u8 = 1;
    pub const SHA256: u8 = 2;
}

/// Computes a DS digest (RFC 4034 §5.1.4) over the child zone's canonical
/// owner name followed by the DNSKEY RDATA (flags, protocol, algorithm,
/// public key), and compares it to `ds_digest`. This is Blueprint Section
/// 9 step 4: "hash the KSK public key and confirm it matches the hash
/// stored in the parent's DS record."
pub fn ds_matches_key(
    child_owner: &OwnedName,
    dnskey_flags: u16,
    dnskey_protocol: u8,
    dnskey_algorithm: u8,
    dnskey_public_key: &[u8],
    ds_digest_type: u8,
    ds_digest: &[u8],
) -> bool {
    let mut buf = Vec::new();
    let mut owner_buf = Vec::new();
    child_owner.to_lowercase().encode(&mut owner_buf);
    buf.extend_from_slice(&owner_buf);
    buf.extend_from_slice(&dnskey_flags.to_be_bytes());
    buf.push(dnskey_protocol);
    buf.push(dnskey_algorithm);
    buf.extend_from_slice(dnskey_public_key);

    let computed: Vec<u8> = match ds_digest_type {
        digest_type::SHA1 => Sha1::digest(&buf).to_vec(),
        digest_type::SHA256 => Sha256::digest(&buf).to_vec(),
        _ => return false,
    };
    computed == ds_digest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_ds_digest_matches_and_detects_tampering() {
        let owner = OwnedName::from_ascii("example.com").unwrap();
        let flags = 257u16; // KSK: zone key + SEP
        let protocol = 3u8;
        let algorithm = 13u8;
        let public_key = vec![1, 2, 3, 4, 5, 6, 7, 8];

        let mut buf = Vec::new();
        let mut owner_buf = Vec::new();
        owner.to_lowercase().encode(&mut owner_buf);
        buf.extend_from_slice(&owner_buf);
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.push(protocol);
        buf.push(algorithm);
        buf.extend_from_slice(&public_key);
        let digest = Sha256::digest(&buf).to_vec();

        assert!(ds_matches_key(&owner, flags, protocol, algorithm, &public_key, digest_type::SHA256, &digest));

        let mut wrong_digest = digest.clone();
        wrong_digest[0] ^= 0xFF;
        assert!(!ds_matches_key(&owner, flags, protocol, algorithm, &public_key, digest_type::SHA256, &wrong_digest));
    }

    #[test]
    fn unsupported_digest_type_is_rejected() {
        let owner = OwnedName::from_ascii("example.com").unwrap();
        assert!(!ds_matches_key(&owner, 257, 3, 13, &[1, 2, 3], 99, &[0u8; 32]));
    }
}
