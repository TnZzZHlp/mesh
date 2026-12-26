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
    pub exit: crate::ExitArgs,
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
    let state = args.exit.apply(&args.state_path)?;
    use crate::upgrade::{self, handover};
    let controller = std::env::args_os().nth(1).is_some_and(|s| s == "host");
    let state_path = args.state_path.clone();
    let identity = args.identity_path.clone();
    let mut platform = NodePlatform::default();
    let joining = handover::joining();
    if joining {
        platform.open_tun = Box::new(|_| Ok(None));
    }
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
            exit_node: state.exit_node,
            exit_bypass: state.exit_bypass,
            exit_bypass_cidrs: vec![],
        },
        platform,
    )
    .await?;
    let admin_app = Router::new()
        .route("/admin/exit", get(admin_exit).post(set_exit))
        .route("/admin/exit/bypass-refresh", post(refresh_exit))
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
    #[cfg(target_os = "linux")]
    if joining {
        handover::join(&admin_state).await?
    }
    if !args.admin_listen.ip().is_loopback()
        && std::env::var("MESH_ALLOW_REMOTE_ADMIN").as_deref() != Ok("1")
    {
        anyhow::bail!(
            "refusing to bind unauthenticated admin API on non-loopback address {} (set MESH_ALLOW_REMOTE_ADMIN=1 to override)",
            args.admin_listen
        );
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let admin_listener = loop {
        match tokio::net::TcpListener::bind(args.admin_listen).await {
            Ok(l) => break l,
            Err(_) if (joining || cfg!(windows)) && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await
            }
            Err(e) => return Err(e.into()),
        }
    };
    if joining {
        admin_state.finish_warmup()
    }
    #[cfg(target_os = "linux")]
    handover::notify("READY=1")?;
    let agent = admin_state.clone();
    tokio::spawn(async move {
        if let Err(e) =
            upgrade::run(agent, state_path, identity, args.allow_relay, controller).await
        {
            tracing::error!(%e,"upgrade agent stopped")
        }
    });
    info!(addr = %args.admin_listen, "local admin/metrics API listening");

    tokio::select! {
        result = admin_state.wait() => result,
        _ = upgrade::shutdown() => {
            info!("received shutdown signal, cleaning up owned routes and shutting down");
            admin_state.shutdown().await
        }
        result = axum::serve(admin_listener, admin_app).into_future() => {
            admin_state.shutdown().await?;
            Ok(result?)
        }
    }
}

type AdminError = (axum::http::StatusCode, String);
fn bad(e: impl std::fmt::Display) -> AdminError {
    (axum::http::StatusCode::BAD_REQUEST, e.to_string())
}
async fn admin_exit(State(st): State<NodeRuntimeHandle>) -> Json<serde_json::Value> {
    let mut v = st.snapshot().await;
    if let Some(obj) = v.as_object_mut() {
        obj.retain(|key, _| key.starts_with("exit_") || key.ends_with("_exit_node"))
    }
    Json(v)
}
async fn set_exit(
    State(st): State<NodeRuntimeHandle>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, AdminError> {
    let mut updated = false;
    if let Some(v) = body.get("exit_bypass") {
        st.set_exit_bypass_config(serde_json::from_value(v.clone()).map_err(bad)?)
            .await
            .map_err(bad)?;
        updated = true;
    }
    if let Some(v) = body.get("exit_node") {
        let id: Option<String> = serde_json::from_value(v.clone()).map_err(bad)?;
        st.set_exit_node(id.map(|s| s.parse()).transpose().map_err(bad)?)
            .await
            .map_err(bad)?;
        updated = true;
    }
    if !updated {
        return Err(bad("missing exit_node or exit_bypass"));
    }
    Ok(admin_exit(State(st)).await)
}
async fn refresh_exit(
    State(st): State<NodeRuntimeHandle>,
) -> Result<Json<Vec<mesh_node::BypassSourceStatus>>, AdminError> {
    st.refresh_exit_bypass_urls().await.map(Json).map_err(bad)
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
