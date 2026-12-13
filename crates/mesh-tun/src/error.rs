use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunError {
    #[error(
        "route conflict: requested {requested} overlaps with existing interface '{interface}' subnet {existing}"
    )]
    RouteConflict {
        requested: String,
        interface: String,
        existing: String,
    },

    #[error(
        "overlapping subnet route rejected: {new_cidr} overlaps with {existing_cidr} (v0.1 single-owner policy)"
    )]
    OverlappingRoute {
        new_cidr: String,
        existing_cidr: String,
    },

    #[error("forbidden route: {0}")]
    ForbiddenRoute(String),

    #[error("tun device error: {0}")]
    Device(String),

    #[error("route command failed: {0}")]
    RouteCommand(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}
