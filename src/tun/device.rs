use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::process::Command;

use anyhow::{Context, Result};
#[cfg(target_os = "freebsd")]
use std::ops::Deref;
#[cfg(target_os = "freebsd")]
use tun::AbstractDevice;

pub struct TunQueue {
    inner: tun::AsyncDevice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv6Config {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl TunQueue {
    #[cfg(target_os = "linux")]
    pub fn open(
        name: &str,
        ipv4: Ipv4Addr,
        netmask: Ipv4Addr,
        ipv6: Option<Ipv6Config>,
        mtu: i32,
    ) -> Result<Self> {
        let mtu = validate_mtu(mtu)?;

        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(ipv4)
            .netmask(netmask)
            .mtu(mtu)
            .up();

        config.platform_config(|platform| {
            platform.ensure_root_privileges(true);
        });

        let device = tun::create_as_async(&config).context("tun::create_as_async failed")?;

        if let Some(ipv6_cfg) = ipv6 {
            add_ipv6_address_linux(name, ipv6_cfg)?;
        }

        Ok(Self { inner: device })
    }

    #[cfg(target_os = "freebsd")]
    pub fn open(
        desired_name: &str,
        ipv4: Ipv4Addr,
        netmask: Ipv4Addr,
        ipv6: Option<Ipv6Config>,
        mtu: i32,
    ) -> Result<Self> {
        use std::ops::Deref;

        let mtu = validate_mtu(mtu)?;

        if interface_exists(desired_name) {
            tracing::info!(name = desired_name, "interface already exists, destroying");
            destroy_interface(desired_name)?;
        }

        let destination = compute_destination(ipv4, netmask)?;

        let mut config = tun::Configuration::default();
        config
            .address(ipv4)
            .destination(destination)
            .netmask(netmask)
            .mtu(mtu)
            .up();

        let mut device = tun::create_as_async(&config).context("tun::create_as_async failed")?;

        let original_name = device
            .deref()
            .tun_name()
            .context("failed to get tun name")?;

        if original_name != desired_name {
            device.set_tun_name(desired_name).with_context(|| {
                format!("failed to rename {} to {}", original_name, desired_name)
            })?;
        }

        if let Some(ipv6_cfg) = ipv6 {
            add_ipv6_address_freebsd(desired_name, ipv6_cfg)?;
        }

        Ok(Self { inner: device })
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    pub fn open(
        name: &str,
        ipv4: Ipv4Addr,
        netmask: Ipv4Addr,
        ipv6: Option<Ipv6Config>,
        mtu: i32,
    ) -> Result<Self> {
        let mtu = validate_mtu(mtu)?;

        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(ipv4)
            .netmask(netmask)
            .mtu(mtu)
            .up();

        let device = tun::create_as_async(&config).context("tun::create_as_async failed")?;

        if ipv6.is_some() {
            anyhow::bail!(
                "ipv6 address assignment is currently supported on linux and freebsd only"
            );
        }

        Ok(Self { inner: device })
    }

    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.recv(buf).await
    }

    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.send(buf).await
    }

    #[cfg(target_os = "freebsd")]
    pub fn interface_name(&self) -> Option<String> {
        self.inner.deref().tun_name().ok()
    }
}

fn validate_mtu(mtu: i32) -> Result<u16> {
    if mtu <= 0 {
        anyhow::bail!("mtu must be > 0");
    }
    u16::try_from(mtu).context("mtu must be <= 65535")
}

fn validate_ipv6_prefix_len(prefix_len: u8) -> Result<()> {
    if prefix_len > 128 {
        anyhow::bail!("ipv6 prefix length must be <= 128");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn add_ipv6_address_linux(ifname: &str, ipv6: Ipv6Config) -> Result<()> {
    validate_ipv6_prefix_len(ipv6.prefix_len)?;
    let cidr = format!("{}/{}", ipv6.addr, ipv6.prefix_len);
    let output = Command::new("ip")
        .args(["-6", "addr", "replace", &cidr, "dev", ifname])
        .output()
        .with_context(|| format!("failed to execute `ip` for interface {ifname}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!("`ip -6 addr replace` failed for {ifname}: {stderr}");
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn add_ipv6_address_freebsd(ifname: &str, ipv6: Ipv6Config) -> Result<()> {
    validate_ipv6_prefix_len(ipv6.prefix_len)?;
    let cidr = format!("{}/{}", ipv6.addr, ipv6.prefix_len);
    let output = Command::new("ifconfig")
        .args([ifname, "inet6", &cidr, "alias"])
        .output()
        .with_context(|| format!("failed to execute `ifconfig` for interface {ifname}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!("`ifconfig inet6 alias` failed for {ifname}: {stderr}");
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn interface_exists(ifname: &str) -> bool {
    match Command::new("ifconfig").arg(ifname).output() {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            tracing::warn!(
                %ifname,
                status = ?output.status.code(),
                %stderr,
                "ifconfig interface probe failed"
            );
            false
        }
        Err(err) => {
            tracing::warn!(
                %ifname,
                error = %err,
                "failed to execute ifconfig for interface probe"
            );
            false
        }
    }
}

#[cfg(target_os = "freebsd")]
fn destroy_interface(ifname: &str) -> Result<()> {
    let output = Command::new("ifconfig")
        .args([ifname, "destroy"])
        .output()
        .with_context(|| format!("failed to destroy interface {ifname}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(%ifname, %stderr, "failed to destroy interface");
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn compute_destination(addr: Ipv4Addr, netmask: Ipv4Addr) -> Result<Ipv4Addr> {
    let addr_u32: u32 = addr.into();
    let mask_u32: u32 = netmask.into();
    let network = addr_u32 & mask_u32;
    let broadcast = network | (!mask_u32);
    let dest = Ipv4Addr::from(broadcast);
    Ok(dest)
}

pub fn summarize_packet(packet: &[u8]) -> String {
    if packet.is_empty() {
        return "empty packet".to_string();
    }

    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let proto = packet[9];
            format!(
                "IPv4 src={src} dst={dst} proto={proto} len={}",
                packet.len()
            )
        }
        6 if packet.len() >= 40 => {
            let mut src = [0_u8; 16];
            let mut dst = [0_u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            let src = Ipv6Addr::from(src);
            let dst = Ipv6Addr::from(dst);
            let next_header = packet[6];
            format!(
                "IPv6 src={src} dst={dst} next_header={next_header} len={}",
                packet.len()
            )
        }
        _ => format!(
            "unknown packet version={} len={}",
            packet[0] >> 4,
            packet.len()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_mtu_accepts_valid_value() {
        let mtu = validate_mtu(1400).unwrap();
        assert_eq!(mtu, 1400);
    }

    #[test]
    fn validate_mtu_rejects_too_small() {
        let err = validate_mtu(0).unwrap_err();
        assert!(err.to_string().contains("mtu must be > 0"));
    }

    #[test]
    fn validate_mtu_rejects_too_large() {
        let err = validate_mtu(70_000).unwrap_err();
        assert!(err.to_string().contains("mtu must be <= 65535"));
    }

    #[test]
    fn validate_ipv6_prefix_len_rejects_too_large() {
        let err = validate_ipv6_prefix_len(129).unwrap_err();
        assert!(
            err.to_string()
                .contains("ipv6 prefix length must be <= 128")
        );
    }

    #[test]
    fn summarize_ipv4_packet() {
        let mut packet = [0_u8; 20];
        packet[0] = 0x45;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let summary = summarize_packet(&packet);
        assert!(summary.contains("IPv4"));
        assert!(summary.contains("src=10.0.0.1"));
        assert!(summary.contains("dst=10.0.0.2"));
        assert!(summary.contains("proto=1"));
    }

    #[test]
    fn summarize_ipv6_packet() {
        let mut packet = [0_u8; 40];
        packet[0] = 0x60;
        packet[6] = 58;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        let summary = summarize_packet(&packet);
        assert!(summary.contains("IPv6"));
        assert!(summary.contains("src=::1"));
        assert!(summary.contains("dst=fd00::2"));
        assert!(summary.contains("next_header=58"));
    }

    #[test]
    #[cfg(target_os = "freebsd")]
    fn compute_destination_calculates_broadcast() {
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        let netmask = Ipv4Addr::new(255, 255, 255, 0);
        let dest = compute_destination(addr, netmask).unwrap();
        assert_eq!(dest, Ipv4Addr::new(10, 0, 0, 255));
    }

    #[test]
    #[cfg(target_os = "freebsd")]
    fn compute_destination_handles_class_c() {
        let addr = Ipv4Addr::new(192, 168, 1, 100);
        let netmask = Ipv4Addr::new(255, 255, 255, 0);
        let dest = compute_destination(addr, netmask).unwrap();
        assert_eq!(dest, Ipv4Addr::new(192, 168, 1, 255));
    }

    #[test]
    fn tun_send_ipv4_packet() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _guard = rt.enter();

        let tun = TunQueue::open(
            "tun_test0",
            Ipv4Addr::new(10, 200, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
            None,
            1400,
        )
        .expect("failed to open tun (need root)");

        rt.block_on(async {
            let mut packet = [0u8; 64];
            packet[0] = 0x45;
            packet[9] = 1;
            packet[12..16].copy_from_slice(&[10, 200, 0, 1]);
            packet[16..20].copy_from_slice(&[10, 200, 0, 2]);

            let n = tun.send(&packet).await.expect("send failed");
            assert_eq!(n, 64);
        });
    }
}
