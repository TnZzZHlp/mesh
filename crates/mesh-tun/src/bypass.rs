use ipnet::{Ipv4Net, Ipv4Subnets};
use std::net::{Ipv4Addr, Ipv6Addr};
pub const PRIVATE_BYPASS_CIDRS: [&str; 8] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseBypassResult {
    pub ipv4_nets: Vec<Ipv4Net>,
    pub ipv6_skipped: usize,
    pub invalid_lines: Vec<String>,
}
pub fn parse_bypass_text(text: &str) -> ParseBypassResult {
    let mut r = ParseBypassResult::default();
    for line in text.lines() {
        let line = line
            .split("//")
            .next()
            .unwrap()
            .split(['#', ';'])
            .next()
            .unwrap();
        for v in line
            .split([',', '，'])
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if let Ok(n) = v.parse::<Ipv4Net>() {
                r.ipv4_nets.push(n)
            } else if let Ok(ip) = v.parse::<Ipv4Addr>() {
                r.ipv4_nets.push(ip.into())
            } else if v.parse::<Ipv6Addr>().is_ok() || v.parse::<ipnet::Ipv6Net>().is_ok() {
                r.ipv6_skipped += 1
            } else {
                r.invalid_lines.push(v.into())
            }
        }
    }
    r.ipv4_nets = collapse_ipv4_nets(&r.ipv4_nets);
    r
}
#[derive(Debug, Clone, Default)]
pub struct Ipv4RangeSet(Vec<(u32, u32)>);
impl Ipv4RangeSet {
    pub fn new(nets: &[Ipv4Net]) -> Self {
        let mut ranges: Vec<_> = nets
            .iter()
            .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
            .collect();
        ranges.sort_unstable();
        let mut result = Self::default();
        for (a, b) in ranges {
            if let Some(last) = result.0.last_mut()
                && a <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(b)
            } else {
                result.0.push((a, b))
            }
        }
        result
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let x = u32::from(ip);
        self.0
            .get(self.0.partition_point(|&(_, b)| b < x))
            .is_some_and(|&(a, _)| a <= x)
    }
}
pub fn collapse_ipv4_nets(n: &[Ipv4Net]) -> Vec<Ipv4Net> {
    Ipv4RangeSet::new(n)
        .0
        .into_iter()
        .flat_map(|(a, b)| Ipv4Subnets::new(a.into(), b.into(), 0))
        .collect()
}
pub fn subtract_ipv4_nets(base: &[Ipv4Net], remove: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut out = vec![];
    let mut cuts = Ipv4RangeSet::new(remove).0.into_iter().peekable();
    for (a, b) in Ipv4RangeSet::new(base).0 {
        let mut start = u64::from(a);
        while let Some(&(lo, hi)) = cuts.peek() {
            if lo > b {
                break;
            }
            if start < u64::from(lo) {
                out.extend(Ipv4Subnets::new((start as u32).into(), (lo - 1).into(), 0))
            }
            start = start.max(u64::from(hi) + 1);
            if hi > b {
                break;
            }
            cuts.next();
        }
        if start <= u64::from(b) {
            out.extend(Ipv4Subnets::new((start as u32).into(), b.into(), 0))
        }
    }
    out
}
pub fn compute_effective_bypass(
    raw: &[Ipv4Net],
    private: bool,
    protected: &[Ipv4Net],
) -> Vec<Ipv4Net> {
    let mut all = raw.to_vec();
    if private {
        all.extend(PRIVATE_BYPASS_CIDRS.map(|s| s.parse::<Ipv4Net>().unwrap()))
    }
    subtract_ipv4_nets(&all, protected)
}
pub fn compute_exit_complement(effective: &[Ipv4Net], protected: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut all = subtract_ipv4_nets(&[Ipv4Net::default()], effective);
    all.extend_from_slice(protected);
    collapse_ipv4_nets(&all)
}
const WINDOWS_RESERVED_BYPASS_EXCLUDES: [&str; 5] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
/// Normalizes effective bypass CIDRs for Windows routing table installation:
/// - removes reserved/non-routable ranges that Windows handles locally
/// - splits any prefix shorter than /2 into /2 subnets so every bypass route
///   strictly beats the TUN /1 exit routes (`0.0.0.0/1`, `128.0.0.0/1`) by LPM.
pub fn normalize_windows_bypass_nets(effective: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let excludes: Vec<Ipv4Net> = WINDOWS_RESERVED_BYPASS_EXCLUDES
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let filtered = subtract_ipv4_nets(effective, &excludes);
    let mut out = Vec::with_capacity(filtered.len());
    for net in filtered {
        if net.prefix_len() < 2 {
            out.extend(net.subnets(2).unwrap());
        } else {
            out.push(net);
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn geo() {
        let mut text = String::from("# test\n1.2.3.0,1.2.3.1 ;foo\n::1 // hi\ninvalid\n");
        for i in 0..5200 {
            text.push_str(&format!("11.{}.{}/24\n", i / 256, i % 256).replace("/24", ".0/24"))
        }
        let r = parse_bypass_text(&text);
        assert_eq!(r.ipv6_skipped, 1);
        assert_eq!(r.invalid_lines, ["invalid"]);
        assert_eq!(r.ipv4_nets[0].to_string(), "1.2.3.0/31");
        assert!(Ipv4RangeSet::new(&r.ipv4_nets).contains([11, 20, 79, 255].into()));
    }
    #[test]
    fn boundaries() {
        let keep =
            parse_bypass_text("0.0.0.0,255.255.255.255,10.203.0.0/24,192.168.2.0/24,8.8.8.8")
                .ipv4_nets;
        let b = compute_effective_bypass(&[Ipv4Net::default()], true, &keep);
        assert_eq!(compute_exit_complement(&b, &[]), keep);
        let s = Ipv4RangeSet::new(&b);
        assert!(s.contains([0, 0, 0, 1].into()));
        assert!(!s.contains([10, 203, 0, 9].into()));
    }
    #[test]
    fn guard() {
        use mesh_protocol::DeviceIdentity;
        let id = DeviceIdentity::from_secret_bytes([1; 32]).node_id();
        let rt = crate::RoutingTable::new(
            std::iter::empty::<(std::net::IpAddr, mesh_protocol::NodeId)>(),
            vec![],
        )
        .with_exit_node(Some(id))
        .with_exit_bypass(&parse_bypass_text("9.9.9.9").ipv4_nets);
        let ip: std::net::Ipv4Addr = [9, 9, 9, 9].into();
        assert_eq!(rt.lookup_with_kind(ip), None);
        assert!(!rt.is_source_authorized(&id, ip));
        assert_eq!(
            rt.lookup_with_kind(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Some((id, true))
        );
    }
    #[test]
    fn windows_bypass_normalization() {
        let protected = parse_bypass_text("10.203.0.0/24,1.1.1.1,8.8.8.8").ipv4_nets;
        let raw = parse_bypass_text("128.0.0.0/1,127.0.0.0/8,192.168.0.0/16,224.0.0.0/4").ipv4_nets;
        let effective = compute_effective_bypass(&raw, true, &protected);
        let win = normalize_windows_bypass_nets(&effective);
        assert!(win.iter().all(|n| n.prefix_len() >= 2));
        let set = Ipv4RangeSet::new(&win);
        assert!(!set.contains([127, 0, 0, 1].into()));
        assert!(!set.contains([169, 254, 1, 1].into()));
        assert!(!set.contains([224, 0, 0, 251].into()));
        assert!(!set.contains([240, 0, 0, 1].into()));
        assert!(!set.contains([0, 0, 0, 1].into()));
        assert!(!set.contains([10, 203, 0, 5].into()));
        assert!(!set.contains([1, 1, 1, 1].into()));
        assert!(set.contains([192, 168, 1, 1].into()));
        assert!(set.contains([203, 0, 113, 1].into()));
    }
}
