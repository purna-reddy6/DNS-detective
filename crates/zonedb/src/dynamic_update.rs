use dns_wire::OwnedRecord;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// One add or delete against a zone (Blueprint Section 4: RFC 2136
/// Dynamic Update).
#[derive(Debug, Clone)]
pub struct ZoneChange {
    pub delete: bool,
    pub record: OwnedRecord,
}

/// A shared secret used to authenticate dynamic updates.
#[derive(Debug, Clone)]
pub struct TsigKey {
    pub name: String,
    pub secret: Vec<u8>,
}

/// Verifies an HMAC-SHA256 MAC over `signed_data` against `key` (RFC 2845
/// §4.2's cryptographic core, used by Blueprint Section 4's "the engine
/// validates the update's transaction signature (TSIG) or cryptographic
/// key"). This implements the HMAC verification primitive only; full TSIG
/// RR wire-format handling (algorithm negotiation, the time-signed/fudge
/// replay window, BADSIG/BADTIME error codes) is out of scope for this
/// project and is a documented simplification -- callers are expected to
/// have already located the MAC bytes and the exact byte range that was
/// signed.
pub fn verify_tsig_mac(signed_data: &[u8], mac: &[u8], key: &TsigKey) -> bool {
    let Ok(mut mac_calc) = HmacSha256::new_from_slice(&key.secret) else {
        return false;
    };
    mac_calc.update(signed_data);
    mac_calc.verify_slice(mac).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_correctly_computed_mac() {
        let key = TsigKey {
            name: "update-key".into(),
            secret: b"supersecretkeymaterial".to_vec(),
        };
        let data = b"the exact bytes of the update message being signed";
        let mut mac_calc = HmacSha256::new_from_slice(&key.secret).unwrap();
        mac_calc.update(data);
        let mac = mac_calc.finalize().into_bytes();
        assert!(verify_tsig_mac(data, &mac, &key));
    }

    #[test]
    fn rejects_a_tampered_message() {
        let key = TsigKey {
            name: "update-key".into(),
            secret: b"supersecretkeymaterial".to_vec(),
        };
        let data = b"the exact bytes of the update message being signed";
        let mut mac_calc = HmacSha256::new_from_slice(&key.secret).unwrap();
        mac_calc.update(data);
        let mac = mac_calc.finalize().into_bytes();
        assert!(!verify_tsig_mac(b"a different message entirely!!!", &mac, &key));
    }

    #[test]
    fn rejects_wrong_key() {
        let key = TsigKey {
            name: "update-key".into(),
            secret: b"supersecretkeymaterial".to_vec(),
        };
        let wrong_key = TsigKey {
            name: "update-key".into(),
            secret: b"a completely different secret".to_vec(),
        };
        let data = b"payload";
        let mut mac_calc = HmacSha256::new_from_slice(&key.secret).unwrap();
        mac_calc.update(data);
        let mac = mac_calc.finalize().into_bytes();
        assert!(!verify_tsig_mac(data, &mac, &wrong_key));
    }
}
