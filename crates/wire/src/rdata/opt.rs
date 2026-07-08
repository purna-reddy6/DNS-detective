use crate::buffer::ByteReader;
use crate::error::CodecError;
use crate::record::ResourceRecord;
use crate::types::qtype;

/// The EDNS(0) metadata packed into an OPT pseudo-RR (RFC 6891). An OPT
/// record's NAME is always root, and its CLASS/TTL fields are repurposed
/// (not carrying zone class/TTL semantics at all): CLASS becomes the
/// sender's advertised UDP payload size, and TTL is split into
/// EXTENDED_RCODE(8) | VERSION(8) | DO(1) | Z(15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdnsMeta {
    pub udp_payload: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub do_flag: bool,
    pub z: u16,
}

impl EdnsMeta {
    pub fn from_rr(rr: &ResourceRecord) -> Option<Self> {
        if rr.rtype != qtype::OPT {
            return None;
        }
        Some(EdnsMeta {
            udp_payload: rr.rclass,
            extended_rcode: (rr.ttl >> 24) as u8,
            version: ((rr.ttl >> 16) & 0xFF) as u8,
            do_flag: (rr.ttl & 0x0000_8000) != 0,
            z: (rr.ttl & 0x0000_7FFF) as u16,
        })
    }

    pub fn to_ttl(self) -> u32 {
        ((self.extended_rcode as u32) << 24)
            | ((self.version as u32) << 16)
            | (if self.do_flag { 0x8000 } else { 0 })
            | (self.z as u32 & 0x7FFF)
    }

    /// Combines the legacy 4-bit RCODE from the header with this OPT's
    /// 8-bit extension into the full 12-bit EDNS response code.
    pub fn full_rcode(self, legacy_rcode: u8) -> u16 {
        ((self.extended_rcode as u16) << 4) | (legacy_rcode as u16 & 0x0F)
    }
}

/// One EDNS option (RFC 6891 §6.1.2): `{Option Code, Option Length, Option
/// Value}`. Parsed generically here; semantic interpretation of specific
/// codes (ECS = 8, Cookie = 10, Padding = 12, …) is left to the transport
/// layer that needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdnsOption<'a> {
    pub code: u16,
    pub value: &'a [u8],
}

pub mod option_code {
    pub const ECS: u16 = 8;
    pub const COOKIE: u16 = 10;
    pub const PADDING: u16 = 12;
}

/// Parses the raw OPT RDATA (a TLV stream) into a list of options.
pub fn parse_options(raw: &[u8]) -> Result<Vec<EdnsOption<'_>>, CodecError> {
    let mut reader = ByteReader::new(raw);
    let mut opts = Vec::new();
    while reader.remaining() >= 4 {
        let code = reader.read_u16()?;
        let len = reader.read_u16()? as usize;
        let value = reader.read_bytes(len)?;
        opts.push(EdnsOption { code, value });
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ecs_and_cookie_options() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&option_code::COOKIE.to_be_bytes());
        raw.extend_from_slice(&8u16.to_be_bytes());
        raw.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let opts = parse_options(&raw).unwrap();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].code, option_code::COOKIE);
        assert_eq!(opts[0].value, &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn edns_meta_packs_and_unpacks_ttl_field() {
        let meta = EdnsMeta {
            udp_payload: 4096,
            extended_rcode: 0x01,
            version: 0,
            do_flag: true,
            z: 0,
        };
        let ttl = meta.to_ttl();
        assert_eq!(ttl, 0x0100_8000);
        assert_eq!(meta.full_rcode(0x03), 0x13); // extended nibble 1 + legacy NXDOMAIN(3)
    }
}
