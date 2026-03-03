use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "freebsd")]
use std::process::Command;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use tun_rs::{AsyncDevice, DeviceBuilder};

pub struct TunQueue {
    inner: AsyncDevice,
    #[cfg(target_os = "freebsd")]
    interface_name: String,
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
        let prefix_len = ipv4_netmask_to_prefix_len(netmask)?;

        let device = DeviceBuilder::new()
            .name(name)
            .ipv4(ipv4, prefix_len, None)
            .mtu(mtu)
            .offload(false)
            .multi_queue(true)
            .build_async()
            .context("tun-rs build_async failed")?;

        if let Some(ipv6_cfg) = ipv6 {
            add_ipv6_address(&device, ipv6_cfg)?;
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
        let mtu = validate_mtu(mtu)?;
        let prefix_len = ipv4_netmask_to_prefix_len(netmask)?;

        if interface_exists(desired_name) {
            tracing::info!(name = desired_name, "interface already exists, destroying");
            destroy_interface(desired_name)?;
        }

        let destination = compute_destination(ipv4, netmask)?;

        let mut builder = DeviceBuilder::new()
            .ipv4(ipv4, prefix_len, Some(destination))
            .mtu(mtu);

        if desired_name.starts_with("tun") {
            builder = builder.name(desired_name);
        }

        let device = builder.build_async().context("tun-rs build_async failed")?;

        let created_name = device
            .name()
            .context("failed to query created tun interface name")?;

        if created_name != desired_name {
            rename_interface(&created_name, desired_name)?;
        }

        if let Some(ipv6_cfg) = ipv6 {
            add_ipv6_address(&device, ipv6_cfg)?;
        }

        Ok(Self {
            inner: device,
            interface_name: desired_name.to_string(),
        })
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
        let prefix_len = ipv4_netmask_to_prefix_len(netmask)?;

        let device = DeviceBuilder::new()
            .name(name)
            .ipv4(ipv4, prefix_len, None)
            .mtu(mtu)
            .build_async()
            .context("tun-rs build_async failed")?;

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

    pub async fn recv_batch<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> std::io::Result<usize> {
        validate_recv_batch_args(bufs, sizes, offset)?;

        #[cfg(target_os = "linux")]
        {
            self.inner
                .recv_multiple(original_buffer, bufs, sizes, offset)
                .await
        }

        #[cfg(not(target_os = "linux"))]
        {
            let len = self.inner.recv(&mut bufs[0].as_mut()[offset..]).await?;
            sizes[0] = len;
            let _ = original_buffer;
            Ok(1)
        }
    }

    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.send(buf).await
    }

    #[cfg(target_os = "linux")]
    pub async fn send_batch_bytes(&self, packets: &[Bytes]) -> std::io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }

        let mut bufs: Vec<BytesMut> = packets
            .iter()
            .map(|payload| BytesMut::from(payload.as_ref()))
            .collect();
        let mut gro_table = Default::default();
        self.inner.send_multiple(&mut gro_table, &mut bufs, 0).await
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn send_batch_bytes(&self, packets: &[Bytes]) -> std::io::Result<usize> {
        let mut total = 0;
        for payload in packets {
            total += self.inner.send(payload).await?;
        }
        Ok(total)
    }

    #[cfg(target_os = "freebsd")]
    pub fn interface_name(&self) -> Option<String> {
        Some(self.interface_name.clone())
    }
}

fn validate_recv_batch_args<B: AsRef<[u8]>>(
    bufs: &[B],
    sizes: &[usize],
    offset: usize,
) -> std::io::Result<()> {
    if bufs.is_empty() || bufs.len() != sizes.len() {
        return Err(std::io::Error::other("bufs error"));
    }

    if bufs.iter().any(|buf| buf.as_ref().len() < offset) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "offset out of bounds",
        ));
    }

    Ok(())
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

fn add_ipv6_address(device: &AsyncDevice, ipv6: Ipv6Config) -> Result<()> {
    validate_ipv6_prefix_len(ipv6.prefix_len)?;
    device
        .add_address_v6(ipv6.addr, ipv6.prefix_len)
        .context("failed to assign ipv6 address via tun-rs")?;
    Ok(())
}

fn ipv4_netmask_to_prefix_len(netmask: Ipv4Addr) -> Result<u8> {
    let bits = u32::from(netmask);
    let ones = bits.count_ones();
    let expected = if ones == 0 {
        0
    } else {
        u32::MAX << (32 - ones)
    };
    if bits != expected {
        anyhow::bail!("invalid non-contiguous netmask: {netmask}");
    }
    u8::try_from(ones).context("invalid netmask prefix length")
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
fn rename_interface(from: &str, to: &str) -> Result<()> {
    let output = Command::new("ifconfig")
        .args([from, "name", to])
        .output()
        .with_context(|| format!("failed to rename interface {from} to {to}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!("`ifconfig {from} name {to}` failed: {stderr}");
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

    fn should_skip_tun_test(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
        })
    }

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
    fn ipv4_netmask_to_prefix_len_accepts_contiguous_mask() {
        let prefix = ipv4_netmask_to_prefix_len(Ipv4Addr::new(255, 255, 255, 0)).unwrap();
        assert_eq!(prefix, 24);
    }

    #[test]
    fn ipv4_netmask_to_prefix_len_rejects_non_contiguous_mask() {
        let err = ipv4_netmask_to_prefix_len(Ipv4Addr::new(255, 0, 255, 0)).unwrap_err();
        assert!(err.to_string().contains("non-contiguous netmask"));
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
    fn recv_batch_args_reject_empty_buffers() {
        let bufs: Vec<Vec<u8>> = Vec::new();
        let sizes = vec![0usize; 1];
        let err = validate_recv_batch_args(&bufs, &sizes, 0).unwrap_err();
        assert!(err.to_string().contains("bufs error"));
    }

    #[test]
    fn recv_batch_args_reject_mismatched_sizes() {
        let bufs = vec![vec![0u8; 256], vec![0u8; 256]];
        let sizes = vec![0usize; 1];
        let err = validate_recv_batch_args(&bufs, &sizes, 0).unwrap_err();
        assert!(err.to_string().contains("bufs error"));
    }

    #[test]
    fn recv_batch_args_reject_offset_out_of_bounds() {
        let bufs = vec![vec![0u8; 8]];
        let sizes = vec![0usize; 1];
        let err = validate_recv_batch_args(&bufs, &sizes, 16).unwrap_err();
        assert!(err.to_string().contains("offset out of bounds"));
    }

    #[test]
    fn recv_batch_args_accept_valid_inputs() {
        let bufs = vec![vec![0u8; 32], vec![0u8; 32]];
        let sizes = vec![0usize; 2];
        validate_recv_batch_args(&bufs, &sizes, 8).unwrap();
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
        );

        let tun = match tun {
            Ok(tun) => tun,
            Err(err) => {
                if should_skip_tun_test(&err) {
                    eprintln!("跳过测试：TUN 打开权限被拒绝");
                    return;
                }
                panic!("failed to open tun: {err}");
            }
        };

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
