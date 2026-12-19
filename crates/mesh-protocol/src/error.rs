use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid frame kind: {0}")]
    InvalidFrameKind(u8),
    #[error("invalid ping frame")]
    InvalidPing,
    #[error("invalid forward frame")]
    InvalidForward,

    #[error("non-zero reserved field or flags: {0}")]
    NonZeroReserved(&'static str),

    #[error("frame truncated: expected at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },

    #[error("frame too large: {size} bytes exceeds limit {limit}")]
    FrameTooLarge { size: usize, limit: usize },

    #[error("invalid network id: {0}")]
    InvalidNetworkId(String),

    #[error("invalid node id: {0}")]
    InvalidNodeId(String),

    #[error("cryptographic verification failed: {0}")]
    CryptoError(String),

    #[error("snapshot expired at {expires_at}, current time {now}")]
    Expired { expires_at: i64, now: i64 },

    #[error("snapshot revision rollback: got {got}, already saw {seen}")]
    RevisionRollback { got: u64, seen: u64 },

    #[error("conflicting snapshot bytes for same revision {0}")]
    ConflictingRevision(u64),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid IPv4 packet: {0}")]
    InvalidIpv4(&'static str),

    #[error("invalid IP packet: {0}")]
    InvalidIp(&'static str),
}
