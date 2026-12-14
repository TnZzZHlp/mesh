use thiserror::Error;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("controller connection failed: {0}")]
    Unreachable(String),

    #[error("protocol error: {0}")]
    Protocol(#[from] mesh_protocol::ProtocolError),

    #[error("transport error: {0}")]
    Transport(#[from] mesh_transport::TransportError),

    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("network not found: {0}")]
    NetworkNotFound(String),

    #[error("member not found: {0}")]
    MemberNotFound(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("IP pool exhausted for network {0}")]
    IpPoolExhausted(String),

    #[error("invalid request: {0}")]
    BadRequest(String),
}
