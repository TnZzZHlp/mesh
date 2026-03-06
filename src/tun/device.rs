use std::{io, net::IpAddr};

#[cfg(any(test, target_os = "freebsd"))]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "freebsd")]
use std::process::Command;

use anyhow::{Context as _, Result};

#[cfg(target_os = "freebsd")]
use anyhow::bail;
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use tokio_stream::Stream;
#[cfg(target_os = "freebsd")]
use tracing::warn;
use tun_rs::{
    AsyncDevice, DeviceBuilder,
    async_framed::{BytesCodec, DeviceFramedRead},
};

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_builder_name(name: Option<&str>) -> Option<&str> {
    name.filter(|name| name.starts_with("tun") || name.starts_with("tap"))
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_ipv4_ifconfig_args(name: &str, ipv4: Ipv4Addr, prefix: u8) -> Result<Vec<String>> {
    let network = ipnet::Ipv4Net::new(ipv4, prefix)
        .with_context(|| format!("invalid IPv4 network {}/{}", ipv4, prefix))?;

    Ok(vec![
        name.to_string(),
        "inet".to_string(),
        ipv4.to_string(),
        network.broadcast().to_string(),
        "netmask".to_string(),
        network.netmask().to_string(),
        "up".to_string(),
    ])
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_ipv6_ifconfig_args(name: &str, ipv6: Ipv6Addr, prefix: u8) -> Vec<String> {
    vec![
        name.to_string(),
        "inet6".to_string(),
        format!("{ipv6}/{prefix}"),
        "up".to_string(),
    ]
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_destroy_ifconfig_args(name: &str) -> Vec<String> {
    vec![name.to_string(), "destroy".to_string()]
}

pub struct TunDevice {
    device: Option<AsyncDevice>,
    name: String,
}

fn map_recv_packet(packet: io::Result<BytesMut>) -> Result<Bytes> {
    packet.map(BytesMut::freeze).map_err(|error| {
        anyhow::Error::new(error).context("failed to receive packet from TUN device")
    })
}

impl TunDevice {
    pub fn create(name: Option<&str>) -> Result<Self> {
        let mut builder = DeviceBuilder::new();

        #[cfg(target_os = "linux")]
        {
            builder = builder.multi_queue(true);
        }

        #[cfg(not(target_os = "freebsd"))]
        if let Some(n) = name {
            builder = builder.name(n);
        }

        #[cfg(target_os = "freebsd")]
        if let Some(n) = freebsd_builder_name(name) {
            builder = builder.name(n);
        }

        let device = builder
            .build_async()
            .context("failed to create TUN device")?;

        let actual_name = device
            .name()
            .context("failed to get TUN device name")?
            .to_string();

        #[cfg(target_os = "freebsd")]
        let name = if let Some(requested_name) = name {
            if freebsd_builder_name(Some(requested_name)).is_none() {
                rename_freebsd_device(&actual_name, requested_name).with_context(|| {
                    format!(
                        "failed to rename TUN device from {} to {}",
                        actual_name, requested_name
                    )
                })?;
                requested_name.to_string()
            } else {
                actual_name.clone()
            }
        } else {
            actual_name.clone()
        };

        #[cfg(not(target_os = "freebsd"))]
        let name = actual_name;

        Ok(Self {
            device: Some(device),
            name,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn set_ip(&self, addr: IpAddr, prefix: u8) -> Result<()> {
        #[cfg(target_os = "freebsd")]
        {
            return self.set_ip_freebsd(addr, prefix);
        }

        #[cfg(not(target_os = "freebsd"))]
        match addr {
            #[allow(clippy::unwrap_used)]
            IpAddr::V4(ipv4) => self
                .device
                .as_ref()
                .unwrap()
                .add_address_v4(ipv4, prefix)
                .with_context(|| format!("failed to set IPv4 address {}/{}", ipv4, prefix)),
            #[allow(clippy::unwrap_used)]
            IpAddr::V6(ipv6) => self
                .device
                .as_ref()
                .unwrap()
                .add_address_v6(ipv6, prefix)
                .with_context(|| format!("failed to set IPv6 address {}/{}", ipv6, prefix)),
        }
    }

    #[cfg(target_os = "freebsd")]
    fn set_ip_freebsd(&self, addr: IpAddr, prefix: u8) -> Result<()> {
        let args = match addr {
            IpAddr::V4(ipv4) => {
                freebsd_ipv4_ifconfig_args(&self.name, ipv4, prefix).with_context(|| {
                    format!(
                        "failed to build IPv4 ifconfig arguments for {}/{}",
                        ipv4, prefix
                    )
                })?
            }
            IpAddr::V6(ipv6) => freebsd_ipv6_ifconfig_args(&self.name, ipv6, prefix),
        };

        run_freebsd_ifconfig(&args)
            .with_context(|| format!("failed to set {} address on {}", addr, self.name))
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        let device = self
            .device
            .as_ref()
            .expect("TUN device missing while receiving packets");

        DeviceFramedRead::new(device, BytesCodec::new()).map(map_recv_packet)
    }

    pub async fn send(&self, packet: Bytes) -> Result<()> {
        self.device
            .as_ref()
            .expect("TUN device missing while sending packets")
            .send(&packet)
            .await
            .context("failed to send packet to TUN device")?;
        Ok(())
    }
}

#[cfg(target_os = "freebsd")]
impl Drop for TunDevice {
    fn drop(&mut self) {
        drop(self.device.take());

        if let Err(error) = destroy_freebsd_device(&self.name) {
            warn!(
                "failed to destroy FreeBSD TUN interface {}: {error:#}",
                self.name
            );
        }
    }
}

#[cfg(target_os = "freebsd")]
fn rename_freebsd_device(current_name: &str, requested_name: &str) -> Result<()> {
    run_freebsd_ifconfig(&[
        current_name.to_string(),
        "name".to_string(),
        requested_name.to_string(),
    ])
}

#[cfg(target_os = "freebsd")]
fn destroy_freebsd_device(name: &str) -> Result<()> {
    run_freebsd_ifconfig(&freebsd_destroy_ifconfig_args(name))
}

#[cfg(target_os = "freebsd")]
fn run_freebsd_ifconfig(args: &[String]) -> Result<()> {
    for program in ["/sbin/ifconfig", "ifconfig"] {
        match Command::new(program).args(args).output() {
            Ok(output) => {
                if output.status.success() {
                    return Ok(());
                }

                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let message = if !stderr.is_empty() { stderr } else { stdout };

                bail!(
                    "{} {} failed{}",
                    program,
                    args.join(" "),
                    if message.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", message)
                    }
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to execute {} {}", program, args.join(" ")));
            }
        }
    }

    bail!("ifconfig binary not found")
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{
        freebsd_builder_name, freebsd_destroy_ifconfig_args, freebsd_ipv4_ifconfig_args,
        freebsd_ipv6_ifconfig_args, map_recv_packet,
    };
    use bytes::BytesMut;

    #[test]
    fn test_freebsd_builder_name_accepts_native_tun_name() {
        assert_eq!(freebsd_builder_name(Some("tun0")), Some("tun0"));
        assert_eq!(freebsd_builder_name(Some("tap1")), Some("tap1"));
    }

    #[test]
    fn test_freebsd_builder_name_skips_custom_rename() {
        assert_eq!(freebsd_builder_name(Some("mesh0")), None);
        assert_eq!(freebsd_builder_name(Some("vpn0")), None);
        assert_eq!(freebsd_builder_name(None), None);
    }

    #[test]
    fn test_freebsd_ipv4_ifconfig_args_use_broadcast_and_netmask() {
        let args = freebsd_ipv4_ifconfig_args("mesh0", Ipv4Addr::new(10, 0, 0, 2), 24).unwrap();
        assert_eq!(
            args,
            vec![
                "mesh0",
                "inet",
                "10.0.0.2",
                "10.0.0.255",
                "netmask",
                "255.255.255.0",
                "up",
            ]
        );
    }

    #[test]
    fn test_freebsd_ipv6_ifconfig_args_include_prefix() {
        let args = freebsd_ipv6_ifconfig_args("mesh0", Ipv6Addr::LOCALHOST, 64);
        assert_eq!(args, vec!["mesh0", "inet6", "::1/64", "up"]);
    }

    #[test]
    fn test_freebsd_destroy_ifconfig_args_use_final_name() {
        let args = freebsd_destroy_ifconfig_args("mesh0");
        assert_eq!(args, vec!["mesh0", "destroy"]);
    }

    #[test]
    fn test_map_recv_packet_freezes_bytesmut() {
        let packet = BytesMut::from(&b"mesh-packet"[..]);

        let result = map_recv_packet(Ok(packet)).unwrap();

        assert_eq!(result, &b"mesh-packet"[..]);
    }

    #[test]
    fn test_map_recv_packet_adds_context() {
        let error = map_recv_packet(Err(Error::new(ErrorKind::BrokenPipe, "boom"))).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("failed to receive packet from TUN device")
        );
    }
}
