use smallvec::SmallVec;

use crate::buffer::{ByteReader, ByteWriter};
use crate::error::CodecError;

/// A domain name decoded in place: each label is a slice borrowed from the
/// original packet buffer. Inline-storable up to 8 labels before spilling
/// to the heap (pathological deep names), per Blueprint Section 7's
/// "zero-copy" intent — no per-label heap allocation on the common path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name<'a>(pub SmallVec<[&'a [u8]; 8]>);

/// Maximum compression-pointer hops followed while decoding a single name.
/// This is defense-in-depth on top of the strictly-decreasing-offset
/// invariant below; either check alone is sufficient to prevent loops, but
/// the blueprint calls out both an offset bound *and* recursion-depth
/// tracking, so both are implemented.
const MAX_POINTER_HOPS: u32 = 128;

impl<'a> Name<'a> {
    pub fn root() -> Name<'static> {
        Name(SmallVec::new())
    }

    pub fn labels(&self) -> &[&'a [u8]] {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Decodes a name starting at the reader's current position, following
    /// compression pointers (RFC 1035 §4.1.4) as needed.
    ///
    /// Loop/forward-reference prevention: a compression pointer's 14-bit
    /// offset must be **strictly less than** the position of the pointer's
    /// own first byte. Because that position strictly decreases on every
    /// hop, an infinite loop (including a pointer pointing at itself or
    /// forward into unparsed data) is structurally impossible — the chain
    /// of visited offsets is strictly decreasing and bounded below by 0.
    /// The `MAX_POINTER_HOPS` counter is defense-in-depth on top of that
    /// invariant, per the blueprint's explicit call for both an offset
    /// bound and recursion-depth tracking.
    pub fn decode(reader: &mut ByteReader<'a>) -> Result<Name<'a>, CodecError> {
        let mut labels: SmallVec<[&'a [u8]; 8]> = SmallVec::new();
        let mut cursor = reader.position();
        let mut jumped = false;
        let mut hops: u32 = 0;
        let mut total_len: usize = 0;

        loop {
            let len_byte = reader.peek_u8_at(cursor)?;
            match len_byte & 0xC0 {
                0x00 => {
                    if len_byte == 0 {
                        cursor += 1;
                        if !jumped {
                            reader.set_position(cursor);
                        }
                        break;
                    }
                    let label_len = len_byte as usize;
                    let label_start = cursor + 1;
                    let label = reader.slice_at(label_start, label_len)?;
                    labels.push(label);
                    total_len += label_len + 1;
                    if total_len > 254 {
                        return Err(CodecError::NameTooLong);
                    }
                    cursor = label_start + label_len;
                }
                0xC0 => {
                    if hops >= MAX_POINTER_HOPS {
                        return Err(CodecError::CompressionLoop);
                    }
                    let hi = reader.peek_u8_at(cursor)?;
                    let lo = reader.peek_u8_at(cursor + 1)?;
                    let offset = (((hi as usize) & 0x3F) << 8) | (lo as usize);
                    // Strictly-decreasing invariant: the jump target must
                    // be before the pointer itself, otherwise reject.
                    if offset >= cursor {
                        return Err(CodecError::CompressionLoop);
                    }
                    if !jumped {
                        reader.set_position(cursor + 2);
                        jumped = true;
                    }
                    cursor = offset;
                    hops += 1;
                }
                _ => return Err(CodecError::InvalidLabel),
            }
        }

        Ok(Name(labels))
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        for label in &self.0 {
            out.write_u8(label.len() as u8);
            out.write_bytes(label);
        }
        out.write_u8(0);
    }

    pub fn eq_ignore_ascii_case(&self, other: &Name) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(other.0.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn to_owned_name(&self) -> OwnedName {
        OwnedName(self.0.iter().map(|l| l.to_vec()).collect())
    }
}

impl<'a> std::fmt::Display for Name<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return write!(f, ".");
        }
        for (i, label) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ".")?;
            }
            write!(f, "{}", String::from_utf8_lossy(label))?;
        }
        Ok(())
    }
}

/// An owned domain name (labels copied onto the heap), used wherever a
/// name must outlive the packet buffer it was originally parsed from —
/// cache entries, zone database records, resolver state. Shared across
/// crates so cache/resolver/zonedb agree on one representation instead of
/// each defining their own.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OwnedName(pub Vec<Vec<u8>>);

impl OwnedName {
    pub fn root() -> Self {
        OwnedName(Vec::new())
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Parses a presentation-format name like `www.example.com` or
    /// `www.example.com.`. Does not handle backslash escapes — sufficient
    /// for the zone files and config this project generates and consumes.
    pub fn from_ascii(s: &str) -> Result<Self, CodecError> {
        let trimmed = s.trim_end_matches('.');
        if trimmed.is_empty() {
            return Ok(OwnedName::root());
        }
        let mut labels = Vec::new();
        let mut total_len = 0usize;
        for part in trimmed.split('.') {
            if part.is_empty() || part.len() > 63 {
                return Err(CodecError::InvalidLabel);
            }
            total_len += part.len() + 1;
            if total_len > 254 {
                return Err(CodecError::NameTooLong);
            }
            labels.push(part.as_bytes().to_vec());
        }
        Ok(OwnedName(labels))
    }

    pub fn to_ascii_string(&self) -> String {
        if self.0.is_empty() {
            return ".".to_string();
        }
        self.0
            .iter()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect::<Vec<_>>()
            .join(".")
    }

    pub fn to_lowercase(&self) -> OwnedName {
        OwnedName(self.0.iter().map(|l| l.to_ascii_lowercase()).collect())
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        for l in &self.0 {
            out.write_u8(l.len() as u8);
            out.write_bytes(l);
        }
        out.write_u8(0);
    }

    /// True if `self` is `parent` or a strict subdomain of `parent`
    /// (case-insensitive suffix match on labels). This is the core
    /// bailiwick / zone-membership primitive used by the resolver and
    /// authoritative server.
    pub fn is_subdomain_of(&self, parent: &OwnedName) -> bool {
        if parent.0.len() > self.0.len() {
            return false;
        }
        let offset = self.0.len() - parent.0.len();
        self.0[offset..]
            .iter()
            .zip(parent.0.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn parent(&self) -> Option<OwnedName> {
        if self.0.is_empty() {
            None
        } else {
            Some(OwnedName(self.0[1..].to_vec()))
        }
    }

    pub fn label_count(&self) -> usize {
        self.0.len()
    }
}

impl<'a> From<&Name<'a>> for OwnedName {
    fn from(n: &Name<'a>) -> Self {
        n.to_owned_name()
    }
}

impl std::fmt::Display for OwnedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_ascii_string())
    }
}

/// Toggles the case of each ASCII-alphabetic byte at random. This is safe
/// to apply directly to encoded wire-format name bytes (length octets are
/// always <= 63 and pointer-marker bytes are always >= 0xC0, neither of
/// which overlaps the ASCII-alphabetic range 0x41-0x5A/0x61-0x7A), which is
/// why it's implemented here rather than only on presentation-format
/// strings. Implements the Vixie 0x20 cache-poisoning countermeasure
/// (Blueprint Section 3).
pub fn apply_0x20(encoded_name: &[u8], rng: &mut impl rand::Rng) -> Vec<u8> {
    encoded_name
        .iter()
        .map(|&b| {
            if b.is_ascii_alphabetic() && rng.gen::<bool>() {
                b ^ 0x20
            } else {
                b
            }
        })
        .collect()
}

/// Validates that a response echoes back the *exact* mixed-case query name
/// that was sent (not merely a case-insensitive match) — the whole point of
/// 0x20 encoding is that an off-path attacker forging a response can't know
/// which case pattern was used, so an exact match raises the entropy an
/// attacker must guess.
pub fn matches_0x20(sent_encoded: &[u8], received_encoded: &[u8]) -> bool {
    sent_encoded == received_encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn encode_name(labels: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        for l in labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn decodes_simple_uncompressed_name() {
        let wire = encode_name(&[b"foo", b"com"]);
        let mut reader = ByteReader::new(&wire);
        let name = Name::decode(&mut reader).unwrap();
        assert_eq!(name.to_string(), "foo.com");
        assert_eq!(reader.position(), wire.len());
    }

    #[test]
    fn decodes_root_name() {
        let wire = [0x00];
        let mut reader = ByteReader::new(&wire);
        let name = Name::decode(&mut reader).unwrap();
        assert!(name.is_root());
        assert_eq!(reader.position(), 1);
    }

    #[test]
    fn follows_a_single_valid_compression_pointer() {
        // Message layout: [0]="foo"+"com"+root (9 bytes) at offset 0,
        // then at offset 9 a name that is just a pointer back to offset 0.
        let mut msg = encode_name(&[b"foo", b"com"]);
        let pointer_offset = msg.len();
        msg.push(0xC0);
        msg.push(0x00); // pointer -> offset 0
        let mut reader = ByteReader::new(&msg);
        reader.set_position(pointer_offset);
        let name = Name::decode(&mut reader).unwrap();
        assert_eq!(name.to_string(), "foo.com");
        // Outer cursor must land right after the 2-byte pointer, not follow
        // the jump.
        assert_eq!(reader.position(), pointer_offset + 2);
    }

    #[test]
    fn rejects_self_referential_pointer_loop() {
        // A pointer at offset 0 that points to offset 0 (itself).
        let msg = [0xC0u8, 0x00];
        let mut reader = ByteReader::new(&msg);
        let err = Name::decode(&mut reader).unwrap_err();
        assert_eq!(err, CodecError::CompressionLoop);
    }

    #[test]
    fn rejects_forward_pointer() {
        // Pointer at offset 0 pointing forward to offset 5, which hasn't
        // been read yet -- must be rejected regardless of what's there.
        let mut msg = vec![0xC0u8, 0x05];
        msg.extend_from_slice(&encode_name(&[b"foo"]));
        let mut reader = ByteReader::new(&msg);
        let err = Name::decode(&mut reader).unwrap_err();
        assert_eq!(err, CodecError::CompressionLoop);
    }

    #[test]
    fn rejects_two_hop_mutual_loop() {
        // offset 0: pointer -> 2 ; offset 2: pointer -> 0. Neither offset
        // is less than the position it's read from on the *second* visit,
        // so this must be rejected even though hop 1 (0 -> 2) looks like a
        // forward jump that's caught immediately.
        let msg = [0xC0u8, 0x02, 0xC0, 0x00];
        let mut reader = ByteReader::new(&msg);
        let err = Name::decode(&mut reader).unwrap_err();
        assert_eq!(err, CodecError::CompressionLoop);
    }

    #[test]
    fn rejects_reserved_label_length_bits() {
        // 0x40 and 0x80 top-bit patterns are reserved/invalid.
        let msg = [0x40u8, 0x00];
        let mut reader = ByteReader::new(&msg);
        assert_eq!(Name::decode(&mut reader).unwrap_err(), CodecError::InvalidLabel);
    }

    #[test]
    fn owned_name_subdomain_check() {
        let child = OwnedName::from_ascii("www.foo.com").unwrap();
        let parent = OwnedName::from_ascii("foo.com").unwrap();
        let unrelated = OwnedName::from_ascii("google.com").unwrap();
        assert!(child.is_subdomain_of(&parent));
        assert!(!unrelated.is_subdomain_of(&parent));
        assert!(parent.is_subdomain_of(&parent)); // a zone is a subdomain of itself
    }

    #[test]
    fn zero_20_round_trip() {
        let original = encode_name(&[b"example", b"com"]);
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mixed = apply_0x20(&original, &mut rng);
        assert!(matches_0x20(&mixed, &mixed.clone()));
        // Case-insensitively still the same name.
        assert!(mixed.eq_ignore_ascii_case(&original));
        // An attacker's guess with a different case pattern must fail
        // the exact-match check even though it's the same name.
        if mixed != original {
            assert!(!matches_0x20(&mixed, &original));
        }
    }
}
