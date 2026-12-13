use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("protocol error: {0}")]
    Protocol(#[from] mesh_protocol::ProtocolError),

    #[error("TLS/crypto error: {0}")]
    Tls(String),

    #[error("certificate error: {0}")]
    Cert(String),

    #[error("peer identity mismatch: expected {expected}, got {actual}")]
    PeerIdentityMismatch { expected: String, actual: String },

    #[error("path MTU too small: usable {usable} bytes < required {required} bytes")]
    MtuTooSmall { usable: usize, required: usize },

    #[error("connection closed: {0}")]
    Closed(String),

    #[error("backpressure: send queue full")]
    QueueFull,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}
