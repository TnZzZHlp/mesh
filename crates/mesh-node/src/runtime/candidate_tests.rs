use super::*;
use crate::path_filter::PathFilter;

#[test]
fn translated_udp_port_survives_local_limit_without_tcp_guess() {
    let ips = (1..=7)
        .map(|i| format!("2606:4700::{i}").parse().unwrap())
        .collect();
    let mapped = "8.8.4.4:41000".parse().unwrap();
    let candidates = discover_local_candidates(ips, Some(mapped), PathFilter(&[]), 9000, 9001, 0);
    assert_eq!(candidates.iter().filter(|c| c.addr.is_ipv6()).count(), 12);
    assert_eq!(candidates.len(), 13);
    assert_eq!(candidates[12].addr, SocketAddr::V4(mapped));
    assert_eq!(candidates[12].transport, CandidateTransport::Quic);
}

#[test]
fn preserved_port_adds_tcp_without_duplicates() {
    let mapped: SocketAddrV4 = "8.8.4.4:9000".parse().unwrap();
    let ip = IpAddr::V4(*mapped.ip());
    for ips in [vec![], vec![ip, ip]] {
        let candidates =
            discover_local_candidates(ips, Some(mapped), PathFilter(&[]), 9000, 9001, 0);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].addr, SocketAddr::V4(mapped));
        assert_eq!(candidates[0].transport, CandidateTransport::Quic);
        assert_eq!(candidates[1].addr, SocketAddr::new(ip, 9001));
        assert_eq!(candidates[1].transport, CandidateTransport::Tcp);
    }
}

#[test]
fn exclusion_blocks_both_reflected_transports() {
    let excluded = ["8.8.0.0/16".parse().unwrap()];
    let mapped = "8.8.4.4:9000".parse().unwrap();
    assert!(
        discover_local_candidates(vec![], Some(mapped), PathFilter(&excluded), 9000, 9001, 0)
            .is_empty()
    );
}
