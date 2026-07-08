use dns_wire::OwnedName;

/// Whether an NSEC record (owned by `nsec_owner`, pointing to
/// `next_domain`) proves that `queried` doesn't exist — i.e. `queried`
/// falls strictly between the two in canonical zone order, handling the
/// wrap-around case where `nsec_owner` is the last name in the zone and
/// `next_domain` wraps back to the zone apex.
///
/// Uses `OwnedName`'s derived (label-vector, left-to-right) `Ord` as an
/// approximation of RFC 4034 §6.1 canonical name ordering — exact for
/// names sharing a common suffix (the common case in a single zone's
/// NSEC chain), the same documented approximation used by
/// `dns-cache::NsecRangeStore`.
pub fn covers(nsec_owner: &OwnedName, next_domain: &OwnedName, queried: &OwnedName) -> bool {
    if next_domain > nsec_owner {
        queried > nsec_owner && queried < next_domain
    } else {
        // Wrap-around: this NSEC is the last one in the zone.
        queried > nsec_owner || queried < next_domain
    }
}

/// Checks whether `rtype` is set in an NSEC/NSEC3 Type Bit Maps field
/// (RFC 4034 §4.1.2): a sequence of `{window block (1 byte), bitmap
/// length (1 byte), bitmap bytes}` windows, one per distinct high byte of
/// the 16-bit type value.
pub fn type_present_in_bitmap(bitmap: &[u8], rtype: u16) -> bool {
    let mut i = 0usize;
    let target_window = (rtype >> 8) as u8;
    while i + 2 <= bitmap.len() {
        let window = bitmap[i];
        let len = bitmap[i + 1] as usize;
        i += 2;
        if i + len > bitmap.len() {
            break;
        }
        let block = &bitmap[i..i + len];
        i += len;
        if window == target_window {
            let byte_idx = ((rtype & 0xFF) / 8) as usize;
            let bit_idx = 7 - ((rtype & 0xFF) % 8) as u8;
            return byte_idx < block.len() && (block[byte_idx] >> bit_idx) & 1 == 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::qtype;

    #[test]
    fn covers_a_name_strictly_between_owner_and_next() {
        let owner = OwnedName::from_ascii("apple.example.com").unwrap();
        let next = OwnedName::from_ascii("elephant.example.com").unwrap();
        let inside = OwnedName::from_ascii("cat.example.com").unwrap();
        let outside = OwnedName::from_ascii("zebra.example.com").unwrap();
        assert!(covers(&owner, &next, &inside));
        assert!(!covers(&owner, &next, &outside));
    }

    #[test]
    fn wrap_around_case_at_end_of_zone() {
        // The last NSEC in a zone points back to the apex.
        let owner = OwnedName::from_ascii("zebra.example.com").unwrap();
        let next = OwnedName::from_ascii("example.com").unwrap(); // wraps to apex
        let after_owner = OwnedName::from_ascii("zzz.example.com").unwrap();
        assert!(covers(&owner, &next, &after_owner));
    }

    #[test]
    fn type_bitmap_detects_present_and_absent_types() {
        // Window 0, covering types 0-255. Set bit for A (1) and SOA (6).
        let mut block = vec![0u8; 4]; // covers types 0-31
        block[0] |= 1 << (7 - (qtype::A % 8)); // type 1
        block[0] |= 1 << (7 - (qtype::SOA % 8)); // type 6
        let mut bitmap = vec![0u8, block.len() as u8];
        bitmap.extend_from_slice(&block);

        assert!(type_present_in_bitmap(&bitmap, qtype::A));
        assert!(type_present_in_bitmap(&bitmap, qtype::SOA));
        assert!(!type_present_in_bitmap(&bitmap, qtype::MX));
    }
}
