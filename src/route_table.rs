use std::net::IpAddr;

use anyhow::Result;

#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub destination: IpAddr,
    pub gateway: Option<IpAddr>,
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use anyhow::Context;

#[cfg(target_os = "linux")]
pub fn lookup_route(dst_ip: IpAddr) -> Result<Option<RouteInfo>> {
    use std::process::Command;

    let dst_str = dst_ip.to_string();
    let args = match dst_ip {
        IpAddr::V4(_) => vec!["-4", "route", "get", &dst_str],
        IpAddr::V6(_) => vec!["-6", "route", "get", &dst_str],
    };

    let output = Command::new("ip")
        .args(&args)
        .output()
        .context("failed to execute ip route get")?;

    if !output.status.success() {
        return Ok(None);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_ip_route_get(&stdout, dst_ip))
}

#[cfg(target_os = "linux")]
fn parse_ip_route_get(output: &str, dst_ip: IpAddr) -> Option<RouteInfo> {
    let line = output.lines().next()?;
    let parts: Vec<&str> = line.split_whitespace().collect();

    let mut gateway = None;
    let mut i = 0;

    while i + 1 < parts.len() {
        match parts[i] {
            "via" => {
                gateway = parts[i + 1].parse::<IpAddr>().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }

    Some(RouteInfo {
        destination: dst_ip,
        gateway,
    })
}

#[cfg(target_os = "freebsd")]
pub fn lookup_route(dst_ip: IpAddr) -> Result<Option<RouteInfo>> {
    use std::process::Command;

    let dst_str = dst_ip.to_string();
    let args = vec!["-n", "get", &dst_str];

    let output = Command::new("route")
        .args(&args)
        .output()
        .context("failed to execute route -n get")?;

    if !output.status.success() {
        return Ok(None);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_freebsd_route_get(&stdout, dst_ip))
}

#[cfg(target_os = "freebsd")]
fn parse_freebsd_route_get(output: &str, dst_ip: IpAddr) -> Option<RouteInfo> {
    let mut gateway = None;

    for line in output.lines() {
        let line = line.trim();
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() == 2 {
            let key = parts[0].trim();
            let value = parts[1].trim();
            if key == "gateway" {
                gateway = value.parse::<IpAddr>().ok();
                break;
            }
        }
    }

    Some(RouteInfo {
        destination: dst_ip,
        gateway,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn lookup_route(_dst_ip: IpAddr) -> Result<Option<RouteInfo>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn test_parse_ip_route_get_with_gateway() {
        let output = "223.6.6.6 via 10.0.0.1 dev mesh0 src 10.0.0.2 uid 0 \n";
        let dst_ip = IpAddr::V4("223.6.6.6".parse().unwrap());
        let route = parse_ip_route_get(output, dst_ip);

        assert!(route.is_some());
        let route = route.unwrap();
        assert_eq!(route.destination, dst_ip);
        assert_eq!(route.gateway, Some(IpAddr::V4("10.0.0.1".parse().unwrap())));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_parse_ip_route_get_without_gateway() {
        let output = "10.0.0.2 dev mesh0 src 10.0.0.1 \n";
        let dst_ip = IpAddr::V4("10.0.0.2".parse().unwrap());
        let route = parse_ip_route_get(output, dst_ip);

        assert!(route.is_some());
        let route = route.unwrap();
        assert_eq!(route.destination, dst_ip);
        assert_eq!(route.gateway, None);
    }

    #[test]
    #[cfg(target_os = "freebsd")]
    fn test_parse_freebsd_route_get_with_gateway() {
        let output = r#"   route to: 223.6.6.6
destination: default
       mask: default
    gateway: 10.0.0.1
  interface: mesh0
"#;
        let dst_ip = IpAddr::V4("223.6.6.6".parse().unwrap());
        let route = parse_freebsd_route_get(output, dst_ip);

        assert!(route.is_some());
        let route = route.unwrap();
        assert_eq!(route.destination, dst_ip);
        assert_eq!(route.gateway, Some(IpAddr::V4("10.0.0.1".parse().unwrap())));
    }

    #[test]
    #[cfg(target_os = "freebsd")]
    fn test_parse_freebsd_route_get_without_gateway() {
        let output = r#"   route to: 10.0.0.2
destination: 10.0.0.2
       mask: 255.255.255.255
  interface: mesh0
"#;
        let dst_ip = IpAddr::V4("10.0.0.2".parse().unwrap());
        let route = parse_freebsd_route_get(output, dst_ip);

        assert!(route.is_some());
        let route = route.unwrap();
        assert_eq!(route.destination, dst_ip);
        assert_eq!(route.gateway, None);
    }
}
