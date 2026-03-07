#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;

fn default_listen_port() -> u16 {
    30003
}

fn default_auto_add_routes() -> bool {
    true
}

fn default_reconnect_interval_ms() -> u64 {
    5000
}

fn default_max_reconnect_attempts() -> u32 {
    0
}

fn default_reconnect_backoff_multiplier() -> f64 {
    2.0
}

fn default_max_reconnect_interval_ms() -> u64 {
    60000
}

fn default_interface_name() -> String {
    "mesh0".to_string()
}

fn default_ipc_socket_path() -> String {
    "/tmp/mesh.sock".to_string()
}

#[derive(Debug, Deserialize)]
pub struct InterfaceConfig {
    pub private_key: String,
    pub address: String,
    #[serde(default = "default_interface_name")]
    pub interface_name: String,
    #[serde(default = "default_ipc_socket_path")]
    pub ipc_socket_path: String,
    #[serde(default = "default_auto_add_routes")]
    pub auto_add_routes: bool,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_reconnect_interval_ms")]
    pub reconnect_interval_ms: u64,
    #[serde(default = "default_max_reconnect_attempts")]
    pub max_reconnect_attempts: u32,
    #[serde(default = "default_reconnect_backoff_multiplier")]
    pub reconnect_backoff_multiplier: f64,
    #[serde(default = "default_max_reconnect_interval_ms")]
    pub max_reconnect_interval_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct PeerConfig {
    pub public_key: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub virtual_ip: String,
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Config {
    pub interface: InterfaceConfig,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {:?}", path))?;
        Self::parse(&content)
    }

    pub fn parse(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("failed to parse config JSON")
    }
}

impl InterfaceConfig {
    pub fn parse_address(&self) -> Result<(IpAddr, u8)> {
        let parts: Vec<&str> = self.address.split('/').collect();
        if parts.len() != 2 {
            bail!(
                "invalid address format '{}', expected CIDR notation (e.g., '10.0.0.1/24')",
                self.address
            );
        }

        let ip: IpAddr = parts[0]
            .parse()
            .with_context(|| format!("invalid IP address: '{}'", parts[0]))?;

        let prefix: u8 = parts[1]
            .parse()
            .with_context(|| format!("invalid prefix length: '{}'", parts[1]))?;

        let max_prefix = if ip.is_ipv4() { 32u8 } else { 128u8 };
        if prefix > max_prefix {
            bail!(
                "prefix length {} exceeds maximum {} for {:?}",
                prefix,
                max_prefix,
                ip
            );
        }

        Ok((ip, prefix))
    }

    pub fn validate(&self) -> Result<()> {
        if self.reconnect_interval_ms == 0 {
            bail!("reconnect_interval_ms must be greater than 0");
        }
        if self.reconnect_backoff_multiplier < 1.0 {
            bail!("reconnect_backoff_multiplier must be at least 1.0");
        }
        if self.max_reconnect_interval_ms < self.reconnect_interval_ms {
            bail!(
                "max_reconnect_interval_ms ({}) must be >= reconnect_interval_ms ({})",
                self.max_reconnect_interval_ms,
                self.reconnect_interval_ms
            );
        }
        Ok(())
    }
}

impl PeerConfig {
    pub fn parse_allowed_ips(&self) -> Result<Vec<IpNet>> {
        self.allowed_ips
            .iter()
            .map(|s| {
                IpNet::from_str(s).with_context(|| format!("invalid allowed_ips entry: '{}'", s))
            })
            .collect()
    }
}
