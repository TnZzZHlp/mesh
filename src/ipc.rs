use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcRequest {
    GetPeers,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InterfaceStatus {
    pub name: String,
    pub public_key: String,
    pub listen_port: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerStatus {
    pub public_key: String,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<String>,
    pub latest_handshake_age_secs: Option<u64>,
    pub persistent_keepalive_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeersResponse {
    pub interface: InterfaceStatus,
    pub peers: Vec<PeerStatus>,
}

pub async fn bind_listener(path: &Path) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to remove existing IPC socket: {}", path.display())
            });
        }
    }

    UnixListener::bind(path)
        .with_context(|| format!("failed to bind IPC socket: {}", path.display()))
}

pub async fn connect(path: &Path) -> Result<UnixStream> {
    UnixStream::connect(path)
        .await
        .with_context(|| format!("failed to connect to IPC socket: {}", path.display()))
}

pub async fn write_json_line<T>(stream: &mut UnixStream, value: &T) -> Result<()>
where
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(value).context("failed to serialize IPC message")?;
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .await
        .context("failed to write IPC message")?;
    Ok(())
}

pub async fn read_json_line<T>(stream: &mut UnixStream) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
{
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let bytes = reader
        .read_line(&mut line)
        .await
        .context("failed to read IPC message")?;
    if bytes == 0 {
        anyhow::bail!("IPC stream closed before response was received");
    }
    serde_json::from_str(line.trim_end()).context("failed to decode IPC message")
}

pub fn format_duration_ago(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds == 0 {
        return "just now".to_string();
    }

    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    let mut parts = Vec::new();

    if hours > 0 {
        parts.push(format_unit(hours, "hour"));
    }
    if minutes > 0 {
        parts.push(format_unit(minutes, "minute"));
    }
    if secs > 0 || parts.is_empty() {
        parts.push(format_unit(secs, "second"));
    }

    format!("{} ago", parts.join(", "))
}

fn format_unit(value: u64, singular: &str) -> String {
    if value == 1 {
        format!("1 {}", singular)
    } else {
        format!("{} {}s", value, singular)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_duration_ago_seconds() {
        assert_eq!(
            format_duration_ago(Duration::from_secs(19)),
            "19 seconds ago"
        );
    }

    #[test]
    fn test_format_duration_ago_minutes_seconds() {
        assert_eq!(
            format_duration_ago(Duration::from_secs(79)),
            "1 minute, 19 seconds ago"
        );
    }

    #[test]
    fn test_format_duration_ago_hours_minutes_seconds() {
        assert_eq!(
            format_duration_ago(Duration::from_secs(11 * 3600 + 28 * 60 + 46)),
            "11 hours, 28 minutes, 46 seconds ago"
        );
    }
}
