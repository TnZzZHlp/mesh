use std::{collections::HashSet, io, net::IpAddr};

#[cfg(any(test, target_os = "freebsd"))]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
use std::process::Command;

use anyhow::{Context as _, Result};
use ipnet::IpNet;

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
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

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_route_add_args(name: &str, network: IpNet) -> Vec<String> {
    freebsd_route_args("add", name, network)
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_route_delete_args(name: &str, network: IpNet) -> Vec<String> {
    freebsd_route_args("delete", name, network)
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_route_args(action: &str, name: &str, network: IpNet) -> Vec<String> {
    let mut args = vec!["-n".to_string(), action.to_string()];

    match network {
        IpNet::V4(net) => {
            if net.prefix_len() == 32 {
                args.push("-host".to_string());
                args.push(net.addr().to_string());
            } else {
                args.push("-net".to_string());
                args.push(net.to_string());
            }
        }
        IpNet::V6(net) => {
            args.push("-inet6".to_string());
            if net.prefix_len() == 128 {
                args.push("-host".to_string());
                args.push(net.addr().to_string());
            } else {
                args.push("-net".to_string());
                args.push(net.to_string());
            }
        }
    }

    args.push("-interface".to_string());
    args.push(name.to_string());
    args
}

#[cfg(any(test, target_os = "linux"))]
fn linux_route_replace_args(name: &str, network: IpNet) -> Vec<String> {
    linux_route_args("replace", name, network)
}

#[cfg(any(test, target_os = "linux"))]
fn linux_route_delete_args(name: &str, network: IpNet) -> Vec<String> {
    linux_route_args("del", name, network)
}

#[cfg(any(test, target_os = "linux"))]
fn linux_route_show_args(network: IpNet) -> Vec<String> {
    let mut args = Vec::with_capacity(4);

    if matches!(network, IpNet::V6(_)) {
        args.push("-6".to_string());
    }

    args.push("route".to_string());
    args.push("show".to_string());
    args.push(network.to_string());

    args
}

#[cfg(any(test, target_os = "linux"))]
fn linux_route_args(action: &str, name: &str, network: IpNet) -> Vec<String> {
    let mut args = Vec::with_capacity(6);

    if matches!(network, IpNet::V6(_)) {
        args.push("-6".to_string());
    }

    args.push("route".to_string());
    args.push(action.to_string());
    args.push(network.to_string());
    args.push("dev".to_string());
    args.push(name.to_string());

    args
}

pub struct TunDevice {
    device: Option<AsyncDevice>,
    name: String,
}

#[cfg(any(test, target_os = "freebsd", target_os = "linux"))]
fn route_token_to_ipnet(token: &str) -> Option<IpNet> {
    if token == "default" {
        return Some(IpNet::from(ipnet::Ipv4Net::default()));
    }

    let normalized = strip_ipv6_zone(token);

    if let Ok(network) = normalized.parse::<IpNet>() {
        return Some(network);
    }

    let addr = normalized.parse::<IpAddr>().ok()?;

    Some(match addr {
        IpAddr::V4(addr) => IpNet::from(ipnet::Ipv4Net::new(addr, 32).ok()?),
        IpAddr::V6(addr) => IpNet::from(ipnet::Ipv6Net::new(addr, 128).ok()?),
    })
}

#[cfg(any(test, target_os = "freebsd", target_os = "linux"))]
fn strip_ipv6_zone(token: &str) -> String {
    let (addr_part, suffix) = token
        .split_once('/')
        .map_or((token, None), |(addr, prefix)| (addr, Some(prefix)));
    let addr_without_zone = addr_part.split('%').next().unwrap_or(addr_part);

    match suffix {
        Some(prefix) => format!("{addr_without_zone}/{prefix}"),
        None => addr_without_zone.to_string(),
    }
}

#[cfg(any(test, target_os = "linux"))]
fn parse_linux_route_show_output(output: &str) -> HashSet<IpNet> {
    let route_kinds = [
        "local",
        "broadcast",
        "multicast",
        "unreachable",
        "prohibit",
        "blackhole",
        "throw",
        "nat",
        "anycast",
    ];

    output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }

            let mut fields = line.split_whitespace();
            let first = fields.next()?;
            let token = if route_kinds.contains(&first) {
                fields.next()?
            } else {
                first
            };

            route_token_to_ipnet(token)
        })
        .collect()
}

#[cfg(any(test, target_os = "freebsd"))]
fn parse_freebsd_netstat_output(output: &str) -> HashSet<IpNet> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with("Internet") || line.starts_with("Destination") {
                return None;
            }

            let token = line.split_whitespace().next()?;
            route_token_to_ipnet(token)
        })
        .collect()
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

    pub fn add_route(&self, network: IpNet) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            run_linux_ip(&linux_route_replace_args(&self.name, network))
                .with_context(|| format!("failed to add route {} via {}", network, self.name))
        }

        #[cfg(target_os = "freebsd")]
        {
            return run_freebsd_route(&freebsd_route_add_args(&self.name, network))
                .with_context(|| format!("failed to add route {} via {}", network, self.name));
        }

        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            let _ = network;
            anyhow::bail!("system route management is not supported on this platform");
        }
    }

    pub fn remove_route(&self, network: IpNet) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            run_linux_ip(&linux_route_delete_args(&self.name, network))
                .with_context(|| format!("failed to remove route {} via {}", network, self.name))
        }

        #[cfg(target_os = "freebsd")]
        {
            return run_freebsd_route(&freebsd_route_delete_args(&self.name, network))
                .with_context(|| format!("failed to remove route {} via {}", network, self.name));
        }

        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            let _ = network;
            anyhow::bail!("system route management is not supported on this platform");
        }
    }

    pub fn existing_routes(&self) -> Result<HashSet<IpNet>> {
        #[cfg(target_os = "linux")]
        {
            let mut ipv4_args = vec!["-o".to_string()];
            ipv4_args.extend(linux_route_show_args(
                IpNet::from(ipnet::Ipv4Net::default()),
            ));

            let mut ipv6_args = vec!["-o".to_string()];
            ipv6_args.extend(linux_route_show_args(
                IpNet::from(ipnet::Ipv6Net::default()),
            ));

            let ipv4_output = run_linux_ip_output(&ipv4_args)?;
            let ipv6_output = run_linux_ip_output(&ipv6_args)?;

            let mut routes =
                parse_linux_route_show_output(&String::from_utf8_lossy(&ipv4_output.stdout));
            routes.extend(parse_linux_route_show_output(&String::from_utf8_lossy(
                &ipv6_output.stdout,
            )));
            Ok(routes)
        }

        #[cfg(target_os = "freebsd")]
        {
            let ipv4_output = run_freebsd_netstat_output(&[
                "-rn".to_string(),
                "-f".to_string(),
                "inet".to_string(),
            ])?;
            let ipv6_output = run_freebsd_netstat_output(&[
                "-rn".to_string(),
                "-f".to_string(),
                "inet6".to_string(),
            ])?;

            let mut routes =
                parse_freebsd_netstat_output(&String::from_utf8_lossy(&ipv4_output.stdout));
            routes.extend(parse_freebsd_netstat_output(&String::from_utf8_lossy(
                &ipv6_output.stdout,
            )));
            return Ok(routes);
        }

        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            anyhow::bail!("system route inspection is not supported on this platform");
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

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
fn run_command(programs: &[&str], args: &[String]) -> Result<()> {
    let output = run_command_output(programs, args)?;
    ensure_command_success(&output, programs[0], args)
}

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
fn run_command_output(programs: &[&str], args: &[String]) -> Result<std::process::Output> {
    for program in programs {
        match Command::new(program).args(args).output() {
            Ok(output) => return Ok(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to execute {} {}", program, args.join(" ")));
            }
        }
    }

    bail!("required command binary not found")
}

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
fn ensure_command_success(
    output: &std::process::Output,
    program: &str,
    args: &[String],
) -> Result<()> {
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
    )
}

#[cfg(target_os = "freebsd")]
fn run_freebsd_ifconfig(args: &[String]) -> Result<()> {
    run_command(&["/sbin/ifconfig", "ifconfig"], args)
}

#[cfg(target_os = "freebsd")]
fn run_freebsd_route(args: &[String]) -> Result<()> {
    run_command(&["/sbin/route", "route"], args)
}

#[cfg(target_os = "linux")]
fn run_linux_ip(args: &[String]) -> Result<()> {
    run_command(&["/sbin/ip", "/usr/sbin/ip", "ip"], args)
}

#[cfg(target_os = "linux")]
fn run_linux_ip_output(args: &[String]) -> Result<std::process::Output> {
    let output = run_command_output(&["/sbin/ip", "/usr/sbin/ip", "ip"], args)?;
    ensure_command_success(&output, "/sbin/ip", args)?;
    Ok(output)
}

#[cfg(target_os = "freebsd")]
fn run_freebsd_netstat_output(args: &[String]) -> Result<std::process::Output> {
    let output = run_command_output(&["/usr/bin/netstat", "/bin/netstat", "netstat"], args)?;
    ensure_command_success(&output, "/usr/bin/netstat", args)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use super::{
        freebsd_builder_name, freebsd_destroy_ifconfig_args, freebsd_ipv4_ifconfig_args,
        freebsd_ipv6_ifconfig_args, freebsd_route_add_args, freebsd_route_delete_args,
        linux_route_delete_args, linux_route_replace_args, linux_route_show_args, map_recv_packet,
        parse_freebsd_netstat_output, parse_linux_route_show_output, route_token_to_ipnet,
    };
    use bytes::BytesMut;
    use ipnet::IpNet;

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
    fn test_freebsd_route_add_args_use_network_for_ipv4_prefix() {
        let args = freebsd_route_add_args("mesh0", IpNet::from_str("10.0.0.0/24").unwrap());

        assert_eq!(
            args,
            vec!["-n", "add", "-net", "10.0.0.0/24", "-interface", "mesh0"]
        );
    }

    #[test]
    fn test_freebsd_route_delete_args_use_host_for_ipv4_host_route() {
        let args = freebsd_route_delete_args("mesh0", IpNet::from_str("10.0.0.2/32").unwrap());

        assert_eq!(
            args,
            vec!["-n", "delete", "-host", "10.0.0.2", "-interface", "mesh0"]
        );
    }

    #[test]
    fn test_freebsd_route_add_args_include_inet6_for_ipv6() {
        let args = freebsd_route_add_args("mesh0", IpNet::from_str("fd00::/64").unwrap());

        assert_eq!(
            args,
            vec![
                "-n",
                "add",
                "-inet6",
                "-net",
                "fd00::/64",
                "-interface",
                "mesh0"
            ]
        );
    }

    #[test]
    fn test_linux_route_replace_args_for_ipv4() {
        let args = linux_route_replace_args("mesh0", IpNet::from_str("10.0.0.0/24").unwrap());

        assert_eq!(
            args,
            vec!["route", "replace", "10.0.0.0/24", "dev", "mesh0"]
        );
    }

    #[test]
    fn test_linux_route_delete_args_for_ipv6() {
        let args = linux_route_delete_args("mesh0", IpNet::from_str("fd00::/64").unwrap());

        assert_eq!(
            args,
            vec!["-6", "route", "del", "fd00::/64", "dev", "mesh0"]
        );
    }

    #[test]
    fn test_linux_route_show_args_for_ipv6() {
        let args = linux_route_show_args(IpNet::from_str("fd00::/64").unwrap());

        assert_eq!(args, vec!["-6", "route", "show", "fd00::/64"]);
    }

    #[test]
    fn test_route_token_to_ipnet_converts_host_and_zone_scoped_tokens() {
        assert_eq!(
            route_token_to_ipnet("10.0.0.2").unwrap(),
            IpNet::from_str("10.0.0.2/32").unwrap()
        );
        assert_eq!(
            route_token_to_ipnet("fe80::1%em0/64").unwrap(),
            IpNet::from_str("fe80::1/64").unwrap()
        );
    }

    #[test]
    fn test_parse_linux_route_show_output_handles_route_types_and_hosts() {
        let routes = parse_linux_route_show_output(
            "10.0.0.0/24 dev eth0\nlocal 10.0.0.2 dev lo proto kernel scope host src 10.0.0.2\nunreachable fd00::/64 dev lo metric 1024\n",
        );

        assert!(routes.contains(&IpNet::from_str("10.0.0.0/24").unwrap()));
        assert!(routes.contains(&IpNet::from_str("10.0.0.2/32").unwrap()));
        assert!(routes.contains(&IpNet::from_str("fd00::/64").unwrap()));
    }

    #[test]
    fn test_parse_freebsd_netstat_output_handles_headers_and_hosts() {
        let routes = parse_freebsd_netstat_output(
            "Internet:\nDestination        Gateway            Flags     Netif Expire\ndefault            192.168.1.1        UGS         em0\n10.0.0.2           link#5             UH          tun0\n\nInternet6:\nDestination                       Gateway                       Flags     Netif Expire\nfd00::%tun0/64                    link#5                        U           tun0\n",
        );

        assert!(routes.contains(&IpNet::from_str("0.0.0.0/0").unwrap()));
        assert!(routes.contains(&IpNet::from_str("10.0.0.2/32").unwrap()));
        assert!(routes.contains(&IpNet::from_str("fd00::/64").unwrap()));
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
