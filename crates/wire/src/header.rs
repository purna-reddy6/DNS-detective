use crate::buffer::{ByteReader, ByteWriter};
use crate::error::CodecError;

pub mod opcode {
    pub const QUERY: u8 = 0;
    pub const NOTIFY: u8 = 4;
    pub const UPDATE: u8 = 5;
}

/// Low 4-bit legacy RCODE space (RFC 1035). EDNS(0) extends this to 12
/// bits via the OPT record's EXTENDED_RCODE field (see `rdata::opt`).
pub mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
}

/// The fixed 12-byte DNS message header (RFC 1035 §4.1.1), decoded
/// bit-for-bit including the DNSSEC-era AD/CD bits (RFC 4035) that reuse
/// what was originally the reserved `Z` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    pub fn decode(reader: &mut ByteReader) -> Result<Self, CodecError> {
        if reader.remaining() < 12 {
            return Err(CodecError::UnexpectedEof);
        }
        let id = reader.read_u16()?;
        let flags1 = reader.read_u8()?;
        let flags2 = reader.read_u8()?;
        let qdcount = reader.read_u16()?;
        let ancount = reader.read_u16()?;
        let nscount = reader.read_u16()?;
        let arcount = reader.read_u16()?;
        Ok(Header {
            id,
            qr: flags1 & 0x80 != 0,
            opcode: (flags1 >> 3) & 0x0F,
            aa: flags1 & 0x04 != 0,
            tc: flags1 & 0x02 != 0,
            rd: flags1 & 0x01 != 0,
            ra: flags2 & 0x80 != 0,
            z: flags2 & 0x40 != 0,
            ad: flags2 & 0x20 != 0,
            cd: flags2 & 0x10 != 0,
            rcode: flags2 & 0x0F,
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        out.write_u16(self.id);
        let mut flags1 = 0u8;
        if self.qr {
            flags1 |= 0x80;
        }
        flags1 |= (self.opcode & 0x0F) << 3;
        if self.aa {
            flags1 |= 0x04;
        }
        if self.tc {
            flags1 |= 0x02;
        }
        if self.rd {
            flags1 |= 0x01;
        }
        let mut flags2 = 0u8;
        if self.ra {
            flags2 |= 0x80;
        }
        if self.z {
            flags2 |= 0x40;
        }
        if self.ad {
            flags2 |= 0x20;
        }
        if self.cd {
            flags2 |= 0x10;
        }
        flags2 |= self.rcode & 0x0F;
        out.write_u8(flags1);
        out.write_u8(flags2);
        out.write_u16(self.qdcount);
        out.write_u16(self.ancount);
        out.write_u16(self.nscount);
        out.write_u16(self.arcount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_flags() {
        let h = Header {
            id: 0xBEEF,
            qr: true,
            opcode: opcode::UPDATE,
            aa: true,
            tc: false,
            rd: true,
            ra: true,
            z: false,
            ad: true,
            cd: false,
            rcode: rcode::SERVFAIL,
            qdcount: 1,
            ancount: 2,
            nscount: 3,
            arcount: 4,
        };
        let mut buf = Vec::new();
        h.encode(&mut buf);
        assert_eq!(buf.len(), 12);
        let mut reader = ByteReader::new(&buf);
        let decoded = Header::decode(&mut reader).unwrap();
        assert_eq!(decoded, h);
    }

    #[test]
    fn rejects_short_buffer() {
        let buf = [0u8; 11];
        let mut reader = ByteReader::new(&buf);
        assert_eq!(Header::decode(&mut reader), Err(CodecError::UnexpectedEof));
    }
}
