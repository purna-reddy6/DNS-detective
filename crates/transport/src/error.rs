use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("upstream query timed out")]
    Timeout,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] dns_wire::CodecError),
    #[error("response failed cache-poisoning countermeasure validation (txid or 0x20 case mismatch)")]
    ValidationFailed,
}
