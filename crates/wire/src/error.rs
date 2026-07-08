use thiserror::Error;

/// Errors produced while decoding or encoding the DNS wire format.
///
/// Per Blueprint Section 2's parser validation rules, an unknown record
/// type or a malformed-but-length-bounded record must never surface as a
/// panic — only genuinely unparseable buffers (too short, bad compression
/// pointers, oversized names) produce an error here.
#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum CodecError {
    #[error("unexpected end of buffer while decoding")]
    UnexpectedEof,
    #[error("invalid domain name label (reserved length-byte bit pattern)")]
    InvalidLabel,
    #[error("compression pointer loop or forward reference detected")]
    CompressionLoop,
    #[error("domain name exceeds 255 octets")]
    NameTooLong,
    #[error("RDLENGTH does not match available record data")]
    InvalidRdlength,
    #[error("message exceeds the maximum permitted size")]
    Truncated,
}
