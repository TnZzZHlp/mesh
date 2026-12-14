use super::*;

fn id(n: u8) -> NodeId {
    NodeId([n; 32])
}
fn vip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, n)
}
fn link(n: u8, rtt_ms: f32) -> LinkMetric {
    LinkMetric {
        neighbor_node_id: id(n),
        rtt_ms,
        loss_rate: 0.,
        effective_mbps: 100.,
    }
}
fn node(n: u8, links: Vec<LinkMetric>) -> NodeLinkReport {
    NodeLinkReport {
        node_id: id(n),
        virtual_ip: vip(n),
        allow_relay: true,
        links,
        updated_at: 0,
    }
}

#[test]
fn disconnected_destination_uses_one_relay() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    router.update(
        vec![
            node(1, vec![link(3, 1.)]),
            node(2, vec![link(3, 80.)]),
            node(3, vec![]),
        ],
        vec![link(2, 150.)],
    );
    assert_eq!(router.routes()[&id(3)].hops_vip, [vip(2), vip(3)]);
    assert_eq!(router.edge_metric(id(2), id(3)).unwrap().rtt_ms, 80.);
    router.update(vec![], vec![]);
    assert!(router.edge_metric(id(2), id(3)).is_none());
}

#[test]
fn degraded_direct_switches_to_two_relays() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let reports = vec![
        node(2, vec![link(3, 80.)]),
        node(3, vec![link(4, 60.)]),
        node(4, vec![]),
    ];
    router.update(reports.clone(), vec![link(4, 100.)]);
    router.update(
        reports,
        vec![
            link(2, 150.),
            LinkMetric {
                loss_rate: 0.2,
                ..link(4, 500.)
            },
        ],
    );
    let path = &router.routes()[&id(4)];
    assert_eq!(path.hops_vip, [vip(2), vip(3), vip(4)]);
    assert_eq!(path.total_cost_ms, 330.);
}

#[test]
fn relay_opt_out_preserves_endpoint() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let mut relay = node(2, vec![link(3, 10.)]);
    relay.allow_relay = false;
    router.update(vec![relay, node(3, vec![])], vec![link(2, 10.)]);
    assert!(router.routes()[&id(2)].is_direct);
    assert!(!router.routes().contains_key(&id(3)));
}

#[test]
fn hysteresis_reprices_and_drops_broken_paths() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let reports = vec![node(2, vec![link(3, 30.)]), node(3, vec![])];
    router.update(reports.clone(), vec![link(3, 50.)]);
    for (old, first) in [(100., 30.), (200., 125.)] {
        router.update(reports.clone(), vec![link(3, old), link(2, first)]);
        assert_eq!(router.routes()[&id(3)].total_cost_ms, old);
        assert!(router.routes()[&id(3)].is_direct);
    }
    router.update(reports.clone(), vec![link(2, 151.)]);
    assert!(!router.routes()[&id(3)].is_direct);
    router.update(reports, vec![link(3, 202.)]);
    assert!(router.routes()[&id(3)].is_direct);
}

#[test]
fn hop_bound_keeps_costlier_short_prefix() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let reports: Vec<_> = (2..=6).map(|n| node(n, vec![link(n + 1, 1.)])).collect();
    router.update(reports.clone(), vec![link(2, 1.)]);
    assert!(!router.routes().contains_key(&id(6)));
    router.update(reports, vec![link(2, 1.), link(3, 100.)]);
    assert_eq!(
        router.routes()[&id(6)].hops_vip,
        [vip(3), vip(4), vip(5), vip(6)]
    );
}
