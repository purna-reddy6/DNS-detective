use crate::error::CodecError;

/// A cursor over a borrowed byte slice used to decode DNS wire format
/// without copying variable-length fields (names, RDATA) out of the
/// original packet buffer.
///
/// This is the practical, `'a`-lifetime-carrying replacement for the
/// blueprint's `ByteBuf` trait: an object-safe `dyn ByteBuf` cannot carry
/// the borrowed lifetime needed for zero-copy decoding, so reading is a
/// concrete struct while writing (which has no such lifetime constraint)
/// remains a `dyn`-safe trait below.
#[derive(Debug, Clone, Copy)]
pub struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn set_position(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn full_buf(&self) -> &'a [u8] {
        self.buf
    }

    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        let b = *self.buf.get(self.pos).ok_or(CodecError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        let hi = self.read_u8()? as u16;
        let lo = self.read_u8()? as u16;
        Ok((hi << 8) | lo)
    }

    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        let a = self.read_u8()? as u32;
        let b = self.read_u8()? as u32;
        let c = self.read_u8()? as u32;
        let d = self.read_u8()? as u32;
        Ok((a << 24) | (b << 16) | (c << 8) | d)
    }

    /// Reads `n` bytes and returns a slice borrowed from the *original*
    /// buffer (lifetime `'a`), not from `self` — this is what makes name
    /// and RDATA decoding zero-copy.
    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::UnexpectedEof)?;
        let s = self.buf.get(self.pos..end).ok_or(CodecError::UnexpectedEof)?;
        self.pos = end;
        Ok(s)
    }

    /// Peeks a single byte at an absolute offset without moving `self.pos`.
    /// Used by name decoding to follow compression pointers on a separate
    /// virtual cursor.
    pub fn peek_u8_at(&self, pos: usize) -> Result<u8, CodecError> {
        self.buf.get(pos).copied().ok_or(CodecError::UnexpectedEof)
    }

    /// Borrows `len` bytes starting at an absolute offset without moving
    /// `self.pos`.
    pub fn slice_at(&self, start: usize, len: usize) -> Result<&'a [u8], CodecError> {
        let end = start.checked_add(len).ok_or(CodecError::UnexpectedEof)?;
        self.buf.get(start..end).ok_or(CodecError::UnexpectedEof)
    }
}

/// A `dyn`-safe sink for serializing DNS wire format. Implemented for
/// `Vec<u8>`; `patch_u16_at` supports the RDLENGTH-backpatching technique
/// used when encoding resource records (the length is only known after the
/// variable-length RDATA has been written).
pub trait ByteWriter {
    fn write_u8(&mut self, v: u8);
    fn write_u16(&mut self, v: u16);
    fn write_u32(&mut self, v: u32);
    fn write_bytes(&mut self, v: &[u8]);
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn patch_u16_at(&mut self, offset: usize, v: u16);
}

impl ByteWriter for Vec<u8> {
    fn write_u8(&mut self, v: u8) {
        self.push(v);
    }
    fn write_u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn write_u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn write_bytes(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn patch_u16_at(&mut self, offset: usize, v: u16) {
        self[offset..offset + 2].copy_from_slice(&v.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_big_endian_integers() {
        let buf = [0x00, 0x0c, 0x12, 0x34, 0x56, 0x78];
        let mut r = ByteReader::new(&buf);
        assert_eq!(r.read_u16().unwrap(), 12);
        assert_eq!(r.read_u32().unwrap(), 0x12345678);
    }

    #[test]
    fn rejects_reads_past_end() {
        let buf = [0x00];
        let mut r = ByteReader::new(&buf);
        assert_eq!(r.read_u16(), Err(CodecError::UnexpectedEof));
    }

    #[test]
    fn writer_backpatches_length() {
        let mut out: Vec<u8> = Vec::new();
        let placeholder = out.len();
        out.write_u16(0);
        let start = out.len();
        out.write_bytes(&[1, 2, 3]);
        let len = (out.len() - start) as u16;
        out.patch_u16_at(placeholder, len);
        assert_eq!(&out, &[0x00, 0x03, 1, 2, 3]);
    }
}
