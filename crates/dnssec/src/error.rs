use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnssecError {
    #[error("unsupported DNSSEC algorithm: {0}")]
    UnsupportedAlgorithm(u8),
    #[error("malformed public key")]
    MalformedKey,
    #[error("malformed signature")]
    MalformedSignature,
    #[error("signature verification failed")]
    SignatureInvalid,
}
