use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

use super::peer_manager::{EndpointReportSnapshot, LinkStateSnapshot, PeerInfo, PeerManager};

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlRequest {
    ListPeers,
    EndpointReport,
    LinkState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlResponse {
    PeersList(Vec<PeerInfo>),
    EndpointReport(EndpointReportSnapshot),
    LinkState(LinkStateSnapshot),
    Error(String),
}

pub async fn run_server(socket_path: &Path, peer_manager: Arc<PeerManager>) -> Result<()> {
    if socket_path.exists() {
        warn!(path = ?socket_path, "removing existing socket file");
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind control socket at {:?}", socket_path))?;

    info!(path = ?socket_path, "control socket server started");

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let pm = peer_manager.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, pm).await {
                        error!(error = %e, "control socket client error");
                    }
                });
            }
            Err(e) => {
                error!(error = %e, "failed to accept control socket connection");
            }
        }
    }
}

async fn handle_client(mut stream: UnixStream, peer_manager: Arc<PeerManager>) -> Result<()> {
    let mut buf = vec![0u8; MAX_FRAME_SIZE];
    let n = stream
        .read(&mut buf)
        .await
        .context("failed to read from control socket")?;

    if n == 0 {
        return Ok(());
    }

    let request: ControlRequest =
        bincode::deserialize(&buf[..n]).context("failed to deserialize control request")?;

    let response = match request {
        ControlRequest::ListPeers => {
            let peers = peer_manager.list_peers();
            ControlResponse::PeersList(peers)
        }
        ControlRequest::EndpointReport => {
            let report = peer_manager.endpoint_report_snapshot();
            ControlResponse::EndpointReport(report)
        }
        ControlRequest::LinkState => {
            let snapshot = peer_manager.link_state_snapshot();
            ControlResponse::LinkState(snapshot)
        }
    };

    let encoded = bincode::serialize(&response).context("failed to serialize response")?;
    stream
        .write_all(&encoded)
        .await
        .context("failed to write response")?;

    Ok(())
}

pub async fn list_peers_client(socket_path: &Path) -> Result<Vec<PeerInfo>> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to control socket at {:?}", socket_path))?;

    let request = ControlRequest::ListPeers;
    let encoded = bincode::serialize(&request).context("failed to serialize control request")?;
    stream
        .write_all(&encoded)
        .await
        .context("failed to send request")?;

    let mut buf = vec![0u8; MAX_FRAME_SIZE];
    let n = stream
        .read(&mut buf)
        .await
        .context("failed to read response")?;

    if n == 0 {
        anyhow::bail!("control socket returned empty response");
    }

    let response: ControlResponse =
        bincode::deserialize(&buf[..n]).context("failed to deserialize response")?;

    match response {
        ControlResponse::PeersList(peers) => Ok(peers),
        ControlResponse::EndpointReport(_) => {
            anyhow::bail!("unexpected endpoint report response for peers request")
        }
        ControlResponse::LinkState(_) => {
            anyhow::bail!("unexpected link-state response for peers request")
        }
        ControlResponse::Error(msg) => anyhow::bail!("server error: {}", msg),
    }
}

pub async fn report_endpoint_client(socket_path: &Path) -> Result<EndpointReportSnapshot> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to control socket at {:?}", socket_path))?;

    let request = ControlRequest::EndpointReport;
    let encoded = bincode::serialize(&request).context("failed to serialize control request")?;
    stream
        .write_all(&encoded)
        .await
        .context("failed to send request")?;

    let mut buf = vec![0u8; MAX_FRAME_SIZE];
    let n = stream
        .read(&mut buf)
        .await
        .context("failed to read response")?;

    if n == 0 {
        anyhow::bail!("control socket returned empty response");
    }

    let response: ControlResponse =
        bincode::deserialize(&buf[..n]).context("failed to deserialize response")?;

    match response {
        ControlResponse::EndpointReport(report) => Ok(report),
        ControlResponse::PeersList(_) => {
            anyhow::bail!("unexpected peers list response for endpoint report request")
        }
        ControlResponse::LinkState(_) => {
            anyhow::bail!("unexpected link-state response for endpoint report request")
        }
        ControlResponse::Error(msg) => anyhow::bail!("server error: {}", msg),
    }
}

pub async fn show_link_state_client(socket_path: &Path) -> Result<LinkStateSnapshot> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to control socket at {:?}", socket_path))?;

    let request = ControlRequest::LinkState;
    let encoded = bincode::serialize(&request).context("failed to serialize control request")?;
    stream
        .write_all(&encoded)
        .await
        .context("failed to send request")?;

    let mut buf = vec![0u8; MAX_FRAME_SIZE];
    let n = stream
        .read(&mut buf)
        .await
        .context("failed to read response")?;

    if n == 0 {
        anyhow::bail!("control socket returned empty response");
    }

    let response: ControlResponse =
        bincode::deserialize(&buf[..n]).context("failed to deserialize response")?;

    match response {
        ControlResponse::LinkState(snapshot) => Ok(snapshot),
        ControlResponse::PeersList(_) => {
            anyhow::bail!("unexpected peers list response for link-state request")
        }
        ControlResponse::EndpointReport(_) => {
            anyhow::bail!("unexpected endpoint report response for link-state request")
        }
        ControlResponse::Error(msg) => anyhow::bail!("server error: {}", msg),
    }
}

pub fn print_peers_table(peers: &[PeerInfo]) {
    if peers.is_empty() {
        println!("No peers connected.");
        return;
    }

    println!(
        "{:<16} {:<15} {:<12} {:<8} ENDPOINTS",
        "NODE ID", "VIRTUAL IP", "HOSTNAME", "HEALTH"
    );
    println!("{}", "-".repeat(80));

    for peer in peers {
        let hostname = peer.hostname.as_deref().unwrap_or("-");
        let endpoints = if peer.endpoints.is_empty() {
            "-".to_string()
        } else {
            peer.endpoints.join(", ")
        };
        println!(
            "{:<16} {:<15} {:<12} {:<8} {}",
            peer.node_id, peer.virtual_ip, hostname, peer.health, endpoints
        );
    }
}

pub fn print_endpoint_report_table(report: &EndpointReportSnapshot) {
    match &report.local {
        Some(local) => {
            println!("Local Report:");
            println!(
                "{:<16} {:<15} {:<12} {:<12} {:<12} {:<12} LATEST_TS",
                "NODE ID", "VIRTUAL IP", "HOSTNAME", "OBSERVED", "PRIVATE", "CONFIGURED"
            );
            println!("{}", "-".repeat(112));
            print_endpoint_report_row(local);
        }
        None => {
            println!("Local Report: unavailable (local node id not set)");
        }
    }

    println!();
    println!("Learned Endpoint Info:");
    if report.learned.is_empty() {
        println!("No learned endpoint info.");
        return;
    }

    println!(
        "{:<16} {:<15} {:<12} {:<12} {:<12} {:<12} LATEST_TS",
        "NODE ID", "VIRTUAL IP", "HOSTNAME", "OBSERVED", "PRIVATE", "CONFIGURED"
    );
    println!("{}", "-".repeat(112));
    for row in &report.learned {
        print_endpoint_report_row(row);
    }
}

fn print_endpoint_report_row(row: &super::peer_manager::EndpointReportRow) {
    let hostname = row.hostname.as_deref().unwrap_or("-");
    let observed = if row.observed_addrs.is_empty() {
        "-".to_string()
    } else {
        row.observed_addrs.join(",")
    };
    let private = if row.private_addrs.is_empty() {
        "-".to_string()
    } else {
        row.private_addrs.join(",")
    };
    let configured = if row.configured_addrs.is_empty() {
        "-".to_string()
    } else {
        row.configured_addrs.join(",")
    };

    println!(
        "{:<16} {:<15} {:<12} {:<12} {:<12} {:<12} {}",
        row.node_id, row.virtual_ip, hostname, observed, private, configured, row.latest_ts_ms
    );
}

pub fn print_link_state_table(snapshot: &LinkStateSnapshot) {
    if snapshot.rows.is_empty() {
        println!("No link state available.");
        return;
    }

    println!(
        "{:<16} {:<15} {:<12} {:<8} {:<12} LAST_SEEN_MS",
        "NODE ID", "VIRTUAL IP", "HOSTNAME", "HEALTH", "ACTIVE PATH"
    );
    println!("{}", "-".repeat(88));

    for row in &snapshot.rows {
        let hostname = row.hostname.as_deref().unwrap_or("-");
        println!(
            "{:<16} {:<15} {:<12} {:<8} {:<12} {}",
            row.node_id, row.virtual_ip, hostname, row.health, row.active_path, row.last_seen_ms
        );
    }
}
