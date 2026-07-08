use smallvec::SmallVec;

use crate::buffer::{ByteReader, ByteWriter};
use crate::error::CodecError;
use crate::header::Header;
use crate::question::Question;
use crate::rdata::opt::EdnsMeta;
use crate::record::ResourceRecord;
use crate::types::qtype;

/// The legacy maximum UDP payload size (RFC 1035 §2.3.4 / minimum path MTU
/// considerations).
pub const LEGACY_MAX_UDP_SIZE: usize = 512;

/// A full DNS message: header plus the four variable-length sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: Header,
    pub questions: SmallVec<[Question<'a>; 1]>,
    pub answers: SmallVec<[ResourceRecord<'a>; 4]>,
    pub authority: SmallVec<[ResourceRecord<'a>; 4]>,
    pub additional: SmallVec<[ResourceRecord<'a>; 4]>,
}

impl<'a> Message<'a> {
    /// Decodes a complete message from `buf`. Validates the 12-byte
    /// minimum before touching the header (Blueprint Section 2 rule 1),
    /// then decodes exactly as many records per section as the header's
    /// counts declare.
    pub fn decode(buf: &'a [u8]) -> Result<Self, CodecError> {
        if buf.len() < 12 {
            return Err(CodecError::UnexpectedEof);
        }
        let mut reader = ByteReader::new(buf);
        let header = Header::decode(&mut reader)?;

        let mut questions = SmallVec::new();
        for _ in 0..header.qdcount {
            questions.push(Question::decode(&mut reader)?);
        }
        let mut answers = SmallVec::new();
        for _ in 0..header.ancount {
            answers.push(ResourceRecord::decode(&mut reader)?);
        }
        let mut authority = SmallVec::new();
        for _ in 0..header.nscount {
            authority.push(ResourceRecord::decode(&mut reader)?);
        }
        let mut additional = SmallVec::new();
        for _ in 0..header.arcount {
            additional.push(ResourceRecord::decode(&mut reader)?);
        }

        Ok(Message {
            header,
            questions,
            answers,
            authority,
            additional,
        })
    }

    /// Encodes the message, recomputing the section counts in the header
    /// from the actual section lengths (so callers can freely mutate
    /// `answers`/`authority`/`additional` without hand-maintaining counts).
    pub fn encode(&self, out: &mut dyn ByteWriter) {
        let mut header = self.header;
        header.qdcount = self.questions.len() as u16;
        header.ancount = self.answers.len() as u16;
        header.nscount = self.authority.len() as u16;
        header.arcount = self.additional.len() as u16;
        header.encode(out);
        for q in &self.questions {
            q.encode(out);
        }
        for r in &self.answers {
            r.encode(out);
        }
        for r in &self.authority {
            r.encode(out);
        }
        for r in &self.additional {
            r.encode(out);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.encode(&mut out);
        out
    }

    /// Finds the OPT pseudo-RR (if any) in the additional section and
    /// decodes its EDNS(0) metadata.
    pub fn edns(&self) -> Option<EdnsMeta> {
        self.additional
            .iter()
            .find(|r| r.rtype == qtype::OPT)
            .and_then(EdnsMeta::from_rr)
    }

    /// The maximum UDP response size this message's sender declared it can
    /// receive: the EDNS(0) advertised payload size if present (clamped to
    /// a sane range), otherwise the legacy 512-byte limit.
    pub fn effective_max_udp_size(&self) -> usize {
        match self.edns() {
            Some(meta) => (meta.udp_payload as usize).clamp(LEGACY_MAX_UDP_SIZE, 65535),
            None => LEGACY_MAX_UDP_SIZE,
        }
    }

    /// Enforces a UDP payload size limit by dropping trailing records
    /// section-by-section (additional, then authority, then answers) and
    /// setting `TC=1`, per RFC 1035 §4.2.1 (legacy 512-byte limit) and RFC
    /// 6891 (EDNS-negotiated limit). The OPT record itself, if present, is
    /// preserved in `additional` for as long as possible so the truncated
    /// response still carries EDNS metadata.
    pub fn truncate_to_fit(&self, max_bytes: usize) -> Message<'a> {
        let mut msg = self.clone();
        if msg.to_bytes().len() <= max_bytes {
            return msg;
        }
        msg.header.tc = true;

        while msg.to_bytes().len() > max_bytes && !msg.additional.is_empty() {
            if let Some(idx) = msg.additional.iter().position(|r| r.rtype != qtype::OPT) {
                msg.additional.remove(idx);
            } else {
                break;
            }
        }
        while msg.to_bytes().len() > max_bytes && !msg.authority.is_empty() {
            msg.authority.pop();
        }
        while msg.to_bytes().len() > max_bytes && !msg.answers.is_empty() {
            msg.answers.pop();
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::rcode;
    use crate::name::Name;
    use crate::record::RData;
    use crate::types::{qclass, qtype};
    use smallvec::smallvec;

    fn make_query(qname_labels: &[&str]) -> Message<'static> {
        // Build via raw bytes then decode, to get real borrowed Name data
        // with a 'static lifetime backing array leaked for the test.
        let mut wire = Vec::new();
        for l in qname_labels {
            wire.push(l.len() as u8);
            wire.extend_from_slice(l.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&qtype::A.to_be_bytes());
        wire.extend_from_slice(&qclass::IN.to_be_bytes());
        let leaked: &'static [u8] = Box::leak(wire.into_boxed_slice());
        let mut reader = ByteReader::new(leaked);
        let q = Question::decode(&mut reader).unwrap();
        Message {
            header: Header {
                id: 1,
                rd: true,
                qdcount: 1,
                ..Default::default()
            },
            questions: smallvec![q],
            answers: SmallVec::new(),
            authority: SmallVec::new(),
            additional: SmallVec::new(),
        }
    }

    #[test]
    fn decode_encode_round_trip() {
        let msg = make_query(&["example", "com"]);
        let bytes = msg.to_bytes();
        let decoded = Message::decode(&bytes).unwrap();
        assert_eq!(decoded.header.qdcount, 1);
        assert_eq!(decoded.questions[0].qname.to_string(), "example.com");
    }

    #[test]
    fn rejects_buffer_shorter_than_header() {
        let buf = [0u8; 4];
        assert_eq!(Message::decode(&buf), Err(CodecError::UnexpectedEof));
    }

    #[test]
    fn truncates_and_sets_tc_when_oversized() {
        let mut msg = make_query(&["example", "com"]);
        msg.header.qr = true;
        msg.header.rcode = rcode::NOERROR;
        // Add many large TXT answers to force the packet over 512 bytes.
        for i in 0..40u32 {
            let name = Name::root(); // shortest possible owner name for the test
            let text = vec![b'x'; 60];
            let mut strings = SmallVec::new();
            let leaked_text: &'static [u8] = Box::leak(text.into_boxed_slice());
            strings.push(leaked_text);
            msg.answers.push(ResourceRecord {
                name: name.clone(),
                rtype: qtype::TXT,
                rclass: qclass::IN,
                ttl: 300 + i,
                rdata: RData::Txt(strings),
            });
        }
        assert!(msg.to_bytes().len() > LEGACY_MAX_UDP_SIZE);
        let truncated = msg.truncate_to_fit(LEGACY_MAX_UDP_SIZE);
        assert!(truncated.header.tc);
        assert!(truncated.to_bytes().len() <= LEGACY_MAX_UDP_SIZE);
        assert!(truncated.answers.len() < msg.answers.len());
    }

    #[test]
    fn effective_max_udp_size_defaults_to_512_without_edns() {
        let msg = make_query(&["a"]);
        assert_eq!(msg.effective_max_udp_size(), LEGACY_MAX_UDP_SIZE);
    }
}
