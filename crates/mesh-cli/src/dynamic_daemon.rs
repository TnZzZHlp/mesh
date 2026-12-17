use anyhow::Result;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use mesh_node::ping::{PingRequest, PingResponse};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub use mesh_node::NodeNetworkState;
use mesh_node::{NodeConfig, NodePlatform, NodeRuntimeHandle, start_node};
use tracing::info;
pub async fn join_network(
    identity_path: &Path,
    state_path: &Path,
    network_id_str: &str,
    bootstrap_addr: Option<SocketAddr>,
    manifest_file: Option<PathBuf>,
    nickname: Option<String>,
) -> Result<()> {
    let rec = mesh_node::join_network(
        identity_path,
        state_path,
        network_id_str,
        bootstrap_addr,
        manifest_file,
        nickname,
    )
    .await?;
    let control_addr = rec.control_addr;
    println!("Join request submitted!");
    println!("  Request ID:   {}", rec.request_id);
    println!("  Node ID:      {}", rec.node_id);
    println!("  Status:       {}", rec.status);
    println!("  Control Addr: {control_addr} (SPKI pinned)");
    println!("  State saved:  {}", state_path.display());
    println!("Ask the network admin to approve this Node ID, then run `mesh daemon run`.");
    Ok(())
}

pub struct DynamicDaemonArgs {
    pub allow_relay: bool,
    pub identity_path: PathBuf,
    pub state_path: PathBuf,
    pub tun_name: String,
    pub quic_port: u16,
    pub tcp_port: u16,
    pub admin_listen: SocketAddr,
    pub poll_secs: u64,
    pub paths: crate::PathArgs,
    pub per_flow_fallback: bool,
    pub skip_conflict_check: bool,
}

pub async fn run_dynamic_daemon(args: DynamicDaemonArgs) -> Result<()> {
    let admin_state = start_node(
        NodeConfig {
            allow_relay: args.allow_relay,
            relay_up_mbps: args.paths.relay_up_mbps,
            relay_down_mbps: args.paths.relay_down_mbps,
            identity_path: args.identity_path,
            state_path: args.state_path,
            tun_name: args.tun_name,
            quic_port: args.quic_port,
            tcp_port: args.tcp_port,

            poll_secs: args.poll_secs,
            advertise_ip: args.paths.advertise_ip,
            exclude_cidr: args.paths.exclude_cidr,
            per_flow_fallback: args.per_flow_fallback,
            skip_conflict_check: args.skip_conflict_check,
            exit_node: None,
        },
        NodePlatform::default(),
    )
    .await?;
    let admin_app = Router::new()
        .route("/admin/peers", get(admin_peers))
        .route("/admin/ping", post(admin_ping))
        .route("/admin/topology", get(admin_topology))
        .route(
            "/admin/path-overrides",
            get(admin_paths).post(admin_set_path),
        )
        .route(
            "/admin/path-overrides/{target}",
            axum::routing::delete(admin_clear_path),
        )
        .route("/admin/routes", get(admin_routes))
        .route("/metrics", get(admin_metrics))
        .with_state(admin_state.clone());
    let admin_listener = tokio::net::TcpListener::bind(args.admin_listen).await?;
    info!(addr = %args.admin_listen, "local admin/metrics API listening");

    tokio::select! {
        result = admin_state.wait() => result,
        _ = tokio::signal::ctrl_c() => {
            info!("received Ctrl-C, cleaning up owned routes and shutting down");
            admin_state.shutdown().await
        }
        result = axum::serve(admin_listener, admin_app).into_future() => {
            admin_state.shutdown().await?;
            Ok(result?)
        }
    }
}

async fn admin_ping(
    State(st): State<NodeRuntimeHandle>,
    Json(req): Json<PingRequest>,
) -> Result<Json<PingResponse>, (axum::http::StatusCode, String)> {
    let result = st.ping(req).await;
    result
        .map(Json)
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn admin_peers(State(st): State<NodeRuntimeHandle>) -> Json<serde_json::Value> {
    Json(st.snapshot().await)
}

async fn admin_routes(State(st): State<NodeRuntimeHandle>) -> Json<serde_json::Value> {
    Json(st.routes().await)
}

async fn admin_topology(State(st): State<NodeRuntimeHandle>) -> Json<serde_json::Value> {
    Json(st.topology().await)
}

async fn admin_paths(State(st): State<NodeRuntimeHandle>) -> Json<serde_json::Value> {
    Json(st.path_overrides().await)
}

async fn admin_set_path(
    State(st): State<NodeRuntimeHandle>,
    Json(req): Json<crate::path_policy::LocalPath>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    st.set_local_path_override(&req.target, req.relays)
        .await
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn admin_clear_path(
    State(st): State<NodeRuntimeHandle>,
    axum::extract::Path(target): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let cleared = st
        .clear_local_path_override(&target)
        .await
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({"ok":true,"cleared":cleared})))
}

async fn admin_metrics(State(st): State<NodeRuntimeHandle>) -> String {
    st.metrics().await
}
