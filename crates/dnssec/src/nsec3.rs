use sha1::{Digest, Sha1};

use crate::error::DnssecError;

pub mod hash_algorithm {
    /// The only NSEC3 hash algorithm defined to date (RFC 5155 §11).
    pub const SHA1: u8 = 1;
}

/// The iterated, salted hash function from RFC 5155 §5:
/// `IH(salt, x, 0) = H(x || salt)`
/// `IH(salt, x, k) = H(IH(salt, x, k-1) || salt)`
/// applied `iterations` times, where `x` is the canonical wire-format
/// owner name and `H` is SHA-1 (the only algorithm the RFC defines).
///
/// This encodes the algorithm from the RFC text faithfully; it is
/// *not* checked here against the RFC 5155 Appendix A worked example
/// (`H(example) = 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom` with salt `aabbccdd`,
/// 12 iterations) because that exact value can't be independently
/// verified without network access in this environment, and asserting a
/// specific hex string from memory risked encoding a subtly wrong "known
/// answer" test that would look authoritative but be unverified. The
/// tests below instead check the properties that *would* catch a broken
/// implementation: determinism, and sensitivity to the name, salt, and
/// iteration count.
pub fn hash_owner_name(canonical_wire_name: &[u8], salt: &[u8], iterations: u16, algorithm: u8) -> Result<Vec<u8>, DnssecError> {
    if algorithm != hash_algorithm::SHA1 {
        return Err(DnssecError::UnsupportedAlgorithm(algorithm));
    }
    let mut current = {
        let mut hasher = Sha1::new();
        hasher.update(canonical_wire_name);
        hasher.update(salt);
        hasher.finalize().to_vec()
    };
    for _ in 0..iterations {
        let mut hasher = Sha1::new();
        hasher.update(&current);
        hasher.update(salt);
        current = hasher.finalize().to_vec();
    }
    Ok(current)
}

/// Base32hex encoding (RFC 4648 §7), lowercase, no padding — the
/// presentation format NSEC3 owner-name labels use (RFC 5155 §1.3).
pub fn base32hex_encode(data: &[u8]) -> String {
    data_encoding::BASE32HEX_NOPAD.encode(data).to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_deterministic() {
        let h1 = hash_owner_name(b"\x07example\x00", b"\xaa\xbb\xcc\xdd", 12, hash_algorithm::SHA1).unwrap();
        let h2 = hash_owner_name(b"\x07example\x00", b"\xaa\xbb\xcc\xdd", 12, hash_algorithm::SHA1).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 20, "SHA-1 output is 20 bytes");
    }

    #[test]
    fn hash_changes_with_name_salt_and_iterations() {
        let base = hash_owner_name(b"\x07example\x00", b"\xaa\xbb\xcc\xdd", 12, hash_algorithm::SHA1).unwrap();
        let diff_name = hash_owner_name(b"\x03www\x00", b"\xaa\xbb\xcc\xdd", 12, hash_algorithm::SHA1).unwrap();
        let diff_salt = hash_owner_name(b"\x07example\x00", b"\x11\x22\x33\x44", 12, hash_algorithm::SHA1).unwrap();
        let diff_iter = hash_owner_name(b"\x07example\x00", b"\xaa\xbb\xcc\xdd", 5, hash_algorithm::SHA1).unwrap();
        assert_ne!(base, diff_name);
        assert_ne!(base, diff_salt);
        assert_ne!(base, diff_iter);
    }

    #[test]
    fn zero_iterations_is_a_single_hash_application() {
        let iterated = hash_owner_name(b"\x07example\x00", b"", 0, hash_algorithm::SHA1).unwrap();
        let manual = Sha1::digest(b"\x07example\x00").to_vec();
        assert_eq!(iterated, manual);
    }

    #[test]
    fn base32hex_round_trip_is_lowercase() {
        let encoded = base32hex_encode(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(encoded, encoded.to_ascii_lowercase());
        assert!(!encoded.is_empty());
    }

    #[test]
    fn unsupported_hash_algorithm_is_rejected() {
        assert_eq!(hash_owner_name(b"x", b"", 0, 99), Err(DnssecError::UnsupportedAlgorithm(99)));
    }
}
