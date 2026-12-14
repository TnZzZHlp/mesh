use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(crate) struct PathFilter<'a>(pub &'a [IpNet]);

impl PathFilter<'_> {
    pub fn allows(self, ip: IpAddr) -> bool {
        !self
            .0
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&ip.to_canonical()))
    }

    pub fn sources(self, local: &[IpAddr], remote: IpAddr) -> Vec<Option<IpAddr>> {
        if !self.allows(remote) {
            return Vec::new();
        }
        let mut sources: Vec<_> = local
            .iter()
            .copied()
            .filter(|ip| ip.is_ipv4() == remote.is_ipv4() && self.allows(*ip))
            .map(Some)
            .collect();
        if self.0.is_empty() && sources.len() <= 1 {
            sources.clear();
            sources.push(None);
        }
        sources
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_sources_cannot_fall_back_to_wildcard_binding() {
        let excluded = [
            "192.168.0.0/16".parse().unwrap(),
            "fd00::/8".parse().unwrap(),
        ];
        let filter = PathFilter(&excluded);
        let blocked = "192.168.1.2".parse().unwrap();
        let allowed = "10.0.0.2".parse().unwrap();
        let remote = "10.0.0.3".parse().unwrap();
        assert!(filter.sources(&[blocked], remote).is_empty());
        assert_eq!(filter.sources(&[blocked, allowed], remote), [Some(allowed)]);
        assert!(filter.sources(&[allowed], blocked).is_empty());
        assert!(!filter.allows("::ffff:192.168.1.2".parse().unwrap()));
        assert!(!filter.allows("fd01::1".parse().unwrap()));
        assert_eq!(PathFilter(&[]).sources(&[allowed], remote), [None]);
    }
}
