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
        jitter_ms: 0.,
        degraded: false,
        bandwidth_measured: false,
    }
}
fn node(n: u8, links: Vec<LinkMetric>) -> NodeLinkReport {
    NodeLinkReport {
        relay_up_mbps: None,
        relay_down_mbps: None,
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
    assert_eq!(path.total_cost_ms, 450.);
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
        assert_eq!(router.routes()[&id(3)].total_cost_ms, old + 30.);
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

#[test]
fn measured_and_declared_bottlenecks_in_either_direction() {
    for (forward, reverse, up, down) in [
        (2., 100., None, None),
        (100., 5., None, None),
        (100., 100., Some(5.), None),
        (100., 100., None, Some(2.)),
        (100., 100., None, None),
    ] {
        let mut router = TopologyRouter::new(id(1), vip(1));
        let measured = |n, bw| LinkMetric {
            effective_mbps: bw,
            bandwidth_measured: true,
            ..link(n, 5.)
        };
        let mut relay = node(2, vec![measured(1, reverse), link(3, 5.)]);
        relay.relay_up_mbps = up;
        relay.relay_down_mbps = down;
        router.update(
            vec![relay, node(3, vec![link(2, 5.), link(1, 70.)])],
            vec![
                measured(2, forward),
                LinkMetric {
                    effective_mbps: 200.,
                    ..link(3, 70.)
                },
            ],
        );
        assert_eq!(
            router.routes()[&id(3)].is_direct,
            forward < 20. || reverse < 20. || up.is_some() || down.is_some()
        );
        if up.is_some() || down.is_some() {
            assert_eq!(router.routes()[&id(2)].total_cost_ms, 5.);
        }
    }
}

#[test]
fn cooldown_confirmation_reset_and_asymmetric_recovery() {
    let start = Instant::now();
    let mut router = TopologyRouter::new(id(1), vip(1));
    let mut refresh = |secs, rtt, loss| {
        router.update_at(
            vec![
                node(2, vec![link(1, 10.), link(3, 10.)]),
                node(3, vec![link(2, 10.), link(1, rtt)]),
            ],
            vec![
                link(2, 10.),
                LinkMetric {
                    loss_rate: loss,
                    ..link(3, rtt)
                },
            ],
            start + Duration::from_secs(secs),
        );
        router.routes()[&id(3)].is_direct
    };
    assert!(refresh(0, 50., 0.));
    for t in [5, 10, 15] {
        assert!(refresh(t, 150., 0.));
    }
    for t in [30, 35, 40] {
        assert!(refresh(t, 80., 0.));
    }
    assert!(refresh(45, 150., 0.08));
    assert!(refresh(50, 50., 0.));
    assert!(refresh(55, 150., 0.));
    assert!(refresh(60, 150., 0.));
    assert!(!refresh(65, 150., 0.));
    assert!(!refresh(95, 51., 0.));
    assert!(!refresh(100, 51., 0.));
    assert!(refresh(105, 51., 0.));
}

#[test]
fn severe_loss_or_degradation_bypasses_confirmation() {
    for (loss_rate, degraded) in [(0.10, false), (0., true)] {
        let mut router = TopologyRouter::new(id(1), vip(1));
        let reports = vec![
            node(2, vec![link(1, 10.), link(3, 10.)]),
            node(3, vec![link(1, 40.), link(2, 10.)]),
        ];
        router.update(reports.clone(), vec![link(2, 10.), link(3, 40.)]);
        router.update(
            reports,
            vec![
                link(2, 10.),
                LinkMetric {
                    loss_rate,
                    degraded,
                    ..link(3, 40.)
                },
            ],
        );
        assert!(!router.routes()[&id(3)].is_direct);
    }
}

#[test]
fn competing_relays_must_win_three_refreshes_in_a_row() {
    let start = Instant::now();
    let mut router = TopologyRouter::new(id(1), vip(1));
    let mut refresh = |t, a, b| {
        router.update_at(
            vec![
                node(2, vec![link(5, 10.)]),
                node(3, vec![link(5, 10.)]),
                node(4, vec![link(5, 10.)]),
                node(5, vec![]),
            ],
            vec![link(2, 100.), link(3, a), link(4, b)],
            start + Duration::from_secs(t),
        );
        router.routes()[&id(5)].next_hop_node_id
    };
    assert_eq!(refresh(0, 150., 150.), id(2));
    assert_eq!(refresh(30, 10., 20.), id(2));
    assert_eq!(refresh(35, 10., 20.), id(2));
    assert_eq!(refresh(40, 20., 10.), id(2));
    assert_eq!(refresh(45, 20., 10.), id(2));
    assert_eq!(refresh(50, 20., 10.), id(4));
}

#[test]
fn reverse_link_severe_loss_or_degradation_triggers_failover() {
    for (loss_rate, degraded) in [(0.10, false), (0., true)] {
        let mut router = TopologyRouter::new(id(1), vip(1));
        router.update(
            vec![
                node(2, vec![link(1, 10.), link(3, 10.)]),
                node(3, vec![link(1, 45.), link(2, 10.)]),
            ],
            vec![link(2, 10.), link(3, 45.)],
        );
        assert!(router.routes()[&id(3)].is_direct);
        router.update(
            vec![
                node(2, vec![link(1, 10.), link(3, 10.)]),
                node(
                    3,
                    vec![
                        LinkMetric {
                            loss_rate,
                            degraded,
                            ..link(1, 45.)
                        },
                        link(2, 10.),
                    ],
                ),
            ],
            vec![link(2, 10.), link(3, 45.)],
        );
        assert!(!router.routes()[&id(3)].is_direct);
    }
}
