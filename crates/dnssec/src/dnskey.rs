/// RFC 4034 Appendix B key-tag algorithm ("for all algorithms other than
/// algorithm 1 [RSA/MD5]", which this project doesn't implement, so the
/// general case is the only one needed). `dnskey_rdata` is the full DNSKEY
/// RDATA: flags(2) + protocol(1) + algorithm(1) + public key.
pub fn key_tag(dnskey_rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &byte) in dnskey_rdata.iter().enumerate() {
        if i & 1 == 0 {
            ac += (byte as u32) << 8;
        } else {
            ac += byte as u32;
        }
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

pub fn key_tag_from_fields(flags: u16, protocol: u8, algorithm: u8, public_key: &[u8]) -> u16 {
    let mut rdata = Vec::with_capacity(4 + public_key.len());
    rdata.extend_from_slice(&flags.to_be_bytes());
    rdata.push(protocol);
    rdata.push(algorithm);
    rdata.extend_from_slice(public_key);
    key_tag(&rdata)
}

/// The DNSKEY "SEP" (Secure Entry Point) flag bit, conventionally used to
/// mark Key Signing Keys (RFC 4034 §2.1.1 / RFC 3757).
pub const FLAG_SEP: u16 = 0x0001;
/// The DNSKEY "Zone Key" flag bit, required to be set on every DNSKEY
/// usable to verify zone data.
pub const FLAG_ZONE_KEY: u16 = 0x0100;

pub fn is_ksk(flags: u16) -> bool {
    flags & FLAG_SEP != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_tag_is_deterministic_and_sensitive_to_input() {
        let rdata_a = {
            let mut v = vec![0x01, 0x00, 0x03, 0x08]; // flags=0x0100(zone key), protocol=3, algorithm=8
            v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            v
        };
        let rdata_b = {
            let mut v = vec![0x01, 0x01, 0x03, 0x08]; // flags differ by one bit
            v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            v
        };
        let tag_a1 = key_tag(&rdata_a);
        let tag_a2 = key_tag(&rdata_a);
        let tag_b = key_tag(&rdata_b);
        assert_eq!(tag_a1, tag_a2, "key tag must be deterministic");
        assert_ne!(tag_a1, tag_b, "changing the key material must change the tag");
    }

    #[test]
    fn sep_flag_detection() {
        assert!(is_ksk(FLAG_ZONE_KEY | FLAG_SEP));
        assert!(!is_ksk(FLAG_ZONE_KEY));
    }
}
