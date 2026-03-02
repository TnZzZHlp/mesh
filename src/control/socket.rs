use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

use super::peer_manager::{EndpointReportSnapshot, PeerInfo, PeerManager};

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum ControlRequest {
    ListPeers,
    EndpointReport,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum ControlResponse {
    PeersList(Vec<PeerInfo>),
    EndpointReport(EndpointReportSnapshot),
    Error(String),
}

pub async fn run_server(socket_path: &Path, peer_manager: Arc<PeerManager>) -> Result<()> {
    if socket_path.exists() {
        warn!(path = ?socket_path, "正在移除已存在的套接字文件");
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind control socket at {:?}", socket_path))?;

    info!(path = ?socket_path, "控制套接字服务器已启动");

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let pm = peer_manager.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, pm).await {
                        error!(error = %e, "控制套接字客户端错误");
                    }
                });
            }
            Err(e) => {
                error!(error = %e, "接受控制套接字连接失败");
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
        rkyv::from_bytes::<ControlRequest, rkyv::rancor::Error>(&buf[..n])
            .context("failed to deserialize control request")?;

    let response = match request {
        ControlRequest::ListPeers => {
            let peers = peer_manager.list_peers();
            ControlResponse::PeersList(peers)
        }
        ControlRequest::EndpointReport => {
            let report = peer_manager.endpoint_report_snapshot();
            ControlResponse::EndpointReport(report)
        }
    };

    let encoded =
        rkyv::to_bytes::<rkyv::rancor::Error>(&response).context("failed to serialize response")?;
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
    let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(&request)
        .context("failed to serialize control request")?;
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
        rkyv::from_bytes::<ControlResponse, rkyv::rancor::Error>(&buf[..n])
            .context("failed to deserialize response")?;

    match response {
        ControlResponse::PeersList(peers) => Ok(peers),
        ControlResponse::EndpointReport(_) => {
            anyhow::bail!("unexpected endpoint report response for peers request")
        }
        ControlResponse::Error(msg) => anyhow::bail!("server error: {}", msg),
    }
}

pub async fn report_endpoint_client(socket_path: &Path) -> Result<EndpointReportSnapshot> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to control socket at {:?}", socket_path))?;

    let request = ControlRequest::EndpointReport;
    let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(&request)
        .context("failed to serialize control request")?;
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
        rkyv::from_bytes::<ControlResponse, rkyv::rancor::Error>(&buf[..n])
            .context("failed to deserialize response")?;

    match response {
        ControlResponse::EndpointReport(report) => Ok(report),
        ControlResponse::PeersList(_) => {
            anyhow::bail!("unexpected peers list response for endpoint report request")
        }
        ControlResponse::Error(msg) => anyhow::bail!("server error: {}", msg),
    }
}

pub fn print_peers_table(peers: &[PeerInfo], verbose: bool) {
    if peers.is_empty() {
        println!("No peers connected.");
        return;
    }

    if verbose {
        println!(
            "{:<16} {:<15} {:<12} {:<8} {:<12} {:<24} {:<14} ENDPOINTS",
            "NODE ID",
            "VIRTUAL IP",
            "HOSTNAME",
            "HEALTH",
            "ACTIVE PATH",
            "PRIMARY ADDR",
            "LAST_SEEN"
        );
        println!("{}", "-".repeat(125));
        for peer in peers {
            let hostname = peer.hostname.as_deref().unwrap_or("-");
            let primary = peer.primary_endpoint.as_deref().unwrap_or("-");
            let endpoints = if peer.endpoints.is_empty() {
                "-".to_string()
            } else {
                peer.endpoints.join(", ")
            };
            println!(
                "{:<16} {:<15} {:<12} {:<8} {:<12} {:<24} {:<14} {}",
                peer.node_id,
                peer.virtual_ip,
                hostname,
                peer.health,
                peer.active_path,
                primary,
                peer.last_seen_ms,
                endpoints
            );
        }
    } else {
        println!(
            "{:<16} {:<15} {:<12} {:<8} {:<12} {:<24}",
            "NODE ID", "VIRTUAL IP", "HOSTNAME", "HEALTH", "ACTIVE PATH", "PRIMARY ADDR"
        );
        println!("{}", "-".repeat(88));
        for peer in peers {
            let hostname = peer.hostname.as_deref().unwrap_or("-");
            let primary = peer.primary_endpoint.as_deref().unwrap_or("-");
            println!(
                "{:<16} {:<15} {:<12} {:<8} {:<12} {:<24}",
                peer.node_id, peer.virtual_ip, hostname, peer.health, peer.active_path, primary
            );
        }
    }
}

pub fn print_endpoint_report_table(report: &EndpointReportSnapshot) {
    match &report.local {
        Some(local) => {
            println!("Local Report:");
            println!(
                "{:<16} {:<15} {:<12} {:<24} {:<24} LATEST_TS",
                "NODE ID", "VIRTUAL IP", "HOSTNAME", "LEARNED", "CONFIGURED"
            );
            println!("{}", "-".repeat(120));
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
        "{:<16} {:<15} {:<12} {:<24} {:<24} LATEST_TS",
        "NODE ID", "VIRTUAL IP", "HOSTNAME", "LEARNED", "CONFIGURED"
    );
    println!("{}", "-".repeat(120));
    for row in &report.learned {
        print_endpoint_report_row(row);
    }
}

fn print_endpoint_report_row(row: &super::peer_manager::EndpointReportRow) {
    let hostname = row.hostname.as_deref().unwrap_or("-");
    let learned = if row.learned_addrs.is_empty() {
        "-".to_string()
    } else {
        row.learned_addrs.join(",")
    };
    let configured = if row.configured_addrs.is_empty() {
        "-".to_string()
    } else {
        row.configured_addrs.join(",")
    };

    println!(
        "{:<16} {:<15} {:<12} {:<24} {:<24} {}",
        row.node_id, row.virtual_ip, hostname, learned, configured, row.latest_ts_ms
    );
}
