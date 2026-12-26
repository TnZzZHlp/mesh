use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::Result;
use mesh_protocol::DeviceIdentity;

/// Return the OS-standard persistent data directory for Mesh:
/// - Linux (root):    `/var/lib/mesh` (matches systemd `StateDirectory=mesh`)
/// - Linux (user):    `$XDG_DATA_HOME/mesh` or `$HOME/.local/share/mesh`
/// - Windows:         `%ProgramData%\Mesh` (fallback `%LOCALAPPDATA%\Mesh`)
/// - macOS:           `$HOME/Library/Application Support/mesh`
pub fn default_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("MESH_DATA_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(pd) = std::env::var("ProgramData")
            && !pd.trim().is_empty()
        {
            return PathBuf::from(pd).join("Mesh");
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA")
            && !la.trim().is_empty()
        {
            return PathBuf::from(la).join("Mesh");
        }
        PathBuf::from(r"C:\ProgramData\Mesh")
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("mesh");
        }
        PathBuf::from("/var/lib/mesh")
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if is_unix_root() {
            return PathBuf::from("/var/lib/mesh");
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("mesh");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("mesh");
        }
        PathBuf::from("/var/lib/mesh")
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_unix_root() -> bool {
    // Check Effective UID (2nd column of `Uid: real effective saved fs` in /proc/self/status)
    // rather than trusting spoofable environment variables like EUID/USER.
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut cols = rest.split_whitespace();
                let real = cols.next();
                let effective = cols.next().or(real);
                return effective == Some("0");
            }
        }
    }
    false
}

pub fn default_identity_path() -> PathBuf {
    default_data_dir().join("identity.pem")
}

pub fn default_state_path() -> PathBuf {
    default_data_dir().join("network.json")
}

pub fn default_db_path() -> PathBuf {
    default_data_dir().join("control.db")
}

/// Load existing Ed25519 identity key, or automatically create directory + key (0600 on Unix).
pub fn ensure_identity(path: &Path) -> Result<DeviceIdentity> {
    if path.exists() {
        let pem = std::fs::read_to_string(path)?;
        return Ok(DeviceIdentity::from_pkcs8_pem(&pem)?);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let id = DeviceIdentity::generate();
    let pem = id.to_pkcs8_pem()?;
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
    }
    Ok(id)
}

/// Pick the first non-loopback physical IPv4 address for advertising the host controller.
pub fn detect_primary_ipv4(skip_iface: &str) -> IpAddr {
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() || iface.name == skip_iface || iface.name.starts_with("zt") {
                continue;
            }
            if let IpAddr::V4(v4) = iface.ip()
                && !v4.is_link_local()
            {
                return IpAddr::V4(v4);
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}
