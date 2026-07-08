use crate::buffer::{ByteReader, ByteWriter};
use crate::error::CodecError;
use crate::name::Name;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question<'a> {
    pub qname: Name<'a>,
    pub qtype: u16,
    pub qclass: u16,
}

impl<'a> Question<'a> {
    pub fn decode(reader: &mut ByteReader<'a>) -> Result<Self, CodecError> {
        let qname = Name::decode(reader)?;
        let qtype = reader.read_u16()?;
        let qclass = reader.read_u16()?;
        Ok(Question {
            qname,
            qtype,
            qclass,
        })
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        self.qname.encode(out);
        out.write_u16(self.qtype);
        out.write_u16(self.qclass);
    }
}
