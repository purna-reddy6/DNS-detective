use thiserror::Error;

#[derive(Debug, Error)]
pub enum ResolverError {
    #[error("maximum CNAME recursion depth exceeded")]
    MaxRecursionExceeded,
    #[error("no authoritative server for this zone could be reached")]
    ServerUnreachable,
    #[error("resolution loop detected (referral cycle back to an already-visited zone)")]
    LoopDetected,
    #[error("codec error: {0}")]
    Codec(#[from] dns_wire::CodecError),
    #[error("transport error: {0}")]
    Transport(#[from] dns_transport::TransportError),
    #[error("cache error: {0}")]
    Cache(#[from] dns_cache::CacheError),
}
