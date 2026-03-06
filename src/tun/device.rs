use std::net::IpAddr;

use anyhow::{Context as _, Result};
use async_stream::try_stream;
use bytes::Bytes;
use tokio_stream::Stream;
use tun_rs::{AsyncDevice, DeviceBuilder};

pub struct TunDevice {
    device: AsyncDevice,
    name: String,
}

impl TunDevice {
    pub fn create(name: Option<&str>) -> Result<Self> {
        let mut builder = DeviceBuilder::new();

        #[cfg(not(target_os = "freebsd"))]
        if let Some(n) = name {
            builder = builder.name(n);
        }

        let device = builder
            .build_async()
            .context("failed to create TUN device")?;

        #[cfg(target_os = "freebsd")]
        if let Some(n) = name {
            device
                .set_name(n)
                .with_context(|| format!("failed to rename TUN device to {}", n))?;
        }

        let name = device
            .name()
            .context("failed to get TUN device name")?
            .to_string();

        Ok(Self { device, name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn set_ip(&self, addr: IpAddr, prefix: u8) -> Result<()> {
        match addr {
            IpAddr::V4(ipv4) => self
                .device
                .add_address_v4(ipv4, prefix)
                .with_context(|| format!("failed to set IPv4 address {}/{}", ipv4, prefix)),
            IpAddr::V6(ipv6) => self
                .device
                .add_address_v6(ipv6, prefix)
                .with_context(|| format!("failed to set IPv6 address {}/{}", ipv6, prefix)),
        }
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        try_stream! {
            let mut buf = vec![0u8; 65535];
            loop {
                let len = self.device.recv(&mut buf).await
                    .context("failed to receive packet from TUN device")?;
                yield Bytes::copy_from_slice(&buf[..len]);
            }
        }
    }

    pub async fn send(&self, packet: Bytes) -> Result<()> {
        self.device
            .send(&packet)
            .await
            .context("failed to send packet to TUN device")?;
        Ok(())
    }
}
