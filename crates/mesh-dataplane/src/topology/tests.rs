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
        supports_forward_v2: true,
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
fn severe_loss_stays_direct_until_disconnect() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let reports = vec![
        node(2, vec![link(3, 80.)]),
        node(3, vec![link(4, 60.)]),
        node(4, vec![]),
    ];
    router.update(reports.clone(), vec![link(4, 100.)]);
    router.update(
        reports.clone(),
        vec![
            link(2, 150.),
            LinkMetric {
                loss_rate: 0.25,
                ..link(4, 500.)
            },
        ],
    );
    assert_eq!(router.routes()[&id(4)].mode, RouteMode::Direct);
    router.update(reports.clone(), vec![link(2, 150.)]);
    let path = &router.routes()[&id(4)];
    assert_eq!(path.hops_vip, [vip(2), vip(3), vip(4)]);
    assert_eq!(path.total_cost_ms, 450.);
    router.update(
        reports,
        vec![
            link(2, 150.),
            LinkMetric {
                degraded: true,
                loss_rate: 0.9,
                ..link(4, 900.)
            },
        ],
    );
    assert!(router.routes()[&id(4)].is_direct);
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
fn light_traffic_does_not_penalize_direct_path() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let direct = LinkMetric {
        bandwidth_measured: true,
        effective_mbps: 0.6,
        ..link(3, 40.)
    };
    assert_eq!(direct_cost(&direct), 40.);
    router.update(
        vec![
            node(2, vec![link(1, 10.), link(3, 10.)]),
            node(3, vec![link(1, 40.), link(2, 10.)]),
        ],
        vec![link(2, 10.), direct],
    );
    assert!(router.routes()[&id(3)].is_direct);
}

#[test]
fn jitter_penalty_is_half_weight_and_capped() {
    for (jitter_ms, penalty) in [(20., 10.), (200., 40.)] {
        assert_eq!(
            direct_cost(&LinkMetric {
                jitter_ms,
                ..link(2, 360.)
            }),
            360. + penalty
        );
    }
}

#[test]
fn only_declared_bottlenecks_penalize_relays_in_either_direction() {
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
            vec![
                relay,
                node(3, vec![link(2, 5.), link(4, 5.)]),
                node(4, vec![link(1, 5.), link(3, 5.)]),
            ],
            vec![
                measured(2, forward),
                LinkMetric {
                    effective_mbps: 200.,
                    ..link(4, 30.)
                },
            ],
        );
        assert_eq!(
            router.routes()[&id(3)].next_hop_node_id == id(4),
            up.is_some() || down.is_some()
        );
        if up.is_some() || down.is_some() {
            assert_eq!(router.routes()[&id(2)].total_cost_ms, 5.);
        }
    }
}

#[test]
fn manual_relay_lock_and_recovery() {
    for end in 3..=5 {
        let mut router = TopologyRouter::new(id(1), vip(1));
        let mut reports: Vec<_> = (2..=end).map(|n| node(n, vec![link(n + 1, 5.)])).collect();
        let direct = vec![link(end, 1.), link(2, 20.)];
        router.update(reports.clone(), direct.clone());
        router.set_manual_overrides(HashMap::from([(
            id(end),
            ManualOverride {
                relays: (2..end).map(id).collect(),
                source: ManualPathSource::Controller,
            },
        )]));
        let route = &router.routes()[&id(end)];
        assert_eq!(route.hops_vip, (2..=end).map(vip).collect::<Vec<_>>());
        assert_eq!(route.mode, RouteMode::Manual);
        assert!(
            matches!(router.resolve_forward(id(end),vip(1)),RouteDecision::Forward{next_hop,..} if next_hop==id(2))
        );
        reports[0].allow_relay = false;
        router.update(reports.clone(), direct.clone());
        assert_eq!(
            router.resolve_forward(id(end), vip(1)),
            RouteDecision::Blocked
        );
        reports[0].allow_relay = true;
        router.update(reports.clone(), vec![link(end, 1.)]);
        assert!(!router.routes()[&id(end)].available);
        router.update(reports, direct);
        assert!(router.routes()[&id(end)].available);
    }
}

#[test]
fn revoked_relay_blocks_cached_manual_route() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    router.update(
        vec![node(2, vec![link(3, 1.)]), node(3, vec![])],
        vec![link(2, 1.), link(3, 1.)],
    );
    router.set_manual_overrides(HashMap::from([(
        id(3),
        ManualOverride {
            relays: vec![id(2)],
            source: ManualPathSource::Local,
        },
    )]));
    assert!(router.routes()[&id(3)].available);
    router.retain_members(&HashMap::from([(vip(1), id(1)), (vip(3), id(3))]));
    assert_eq!(
        router.resolve_forward(id(3), vip(1)),
        RouteDecision::Blocked
    );
    assert!(router.routes()[&id(3)].forward_header(vip(1)).is_none());
}

#[test]
fn manual_direct_never_uses_relay() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    router.set_manual_overrides(HashMap::from([(
        id(3),
        ManualOverride {
            relays: vec![],
            source: ManualPathSource::Local,
        },
    )]));
    router.update(
        vec![node(2, vec![link(3, 1.)]), node(3, vec![])],
        vec![link(2, 1.)],
    );
    assert_eq!(
        router.resolve_forward(id(3), vip(1)),
        RouteDecision::Blocked
    );
    router.update(
        vec![node(2, vec![link(3, 1.)]), node(3, vec![])],
        vec![link(2, 1.), link(3, 500.)],
    );
    assert_eq!(router.resolve_forward(id(3), vip(1)), RouteDecision::Direct);
    router.update(
        vec![node(2, vec![link(3, 1.)]), node(3, vec![])],
        vec![link(2, 1.)],
    );
    router.set_manual_overrides(HashMap::new());
    assert_eq!(router.routes()[&id(3)].mode, RouteMode::AutoMultiHop);
}

#[test]
fn forward_only_severe_loss_keeps_direct() {
    for (loss_rate, degraded) in [(0.10, false), (0., true), (0.25, false)] {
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
        assert!(router.routes()[&id(3)].is_direct);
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
    for t in [5, 10, 15] {
        assert_eq!(refresh(t, 10., 20.), id(2));
    }
    assert_eq!(refresh(25, 150., 150.), id(2));
    assert_eq!(refresh(30, 10., 20.), id(2));
    assert_eq!(refresh(35, 10., 20.), id(2));
    assert_eq!(refresh(40, 20., 10.), id(2));
    assert_eq!(refresh(45, 20., 10.), id(2));
    assert_eq!(refresh(50, 20., 10.), id(4));
}

#[test]
fn reverse_only_severe_loss_keeps_direct() {
    for (loss_rate, degraded) in [(0.10, false), (0., true), (0.25, false)] {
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
        assert!(router.routes()[&id(3)].is_direct);
    }
}

#[test]
fn legacy_relay_does_not_suppress_working_v2_relay() {
    let mut router = TopologyRouter::new(id(1), vip(1));
    let mut legacy_relay = node(2, vec![link(1, 5.), link(4, 5.)]);
    legacy_relay.supports_forward_v2 = false;
    let v2_relay = node(3, vec![link(1, 20.), link(4, 20.)]);
    let dest = node(4, vec![link(2, 5.), link(3, 20.)]);
    router.update(
        vec![legacy_relay, v2_relay, dest],
        vec![link(2, 5.), link(3, 20.)],
    );
    let route = &router.routes()[&id(4)];
    assert!(route.available);
    assert!(route.all_hops_support_v2);
    assert_eq!(route.next_hop_node_id, id(3));
    assert!(matches!(
        router.resolve_forward_v2(id(4), vip(1)),
        RouteDecisionV2::Forward { next_hop, header_v2: Some(_), header_v1: None } if next_hop == id(3)
    ));

    // Manual override forcing traffic through the legacy relay must be marked unavailable & blocked.
    router.set_manual_overrides(HashMap::from([(
        id(4),
        ManualOverride {
            relays: vec![id(2)],
            source: ManualPathSource::Local,
        },
    )]));
    assert!(!router.routes()[&id(4)].available);
    assert_eq!(
        router.resolve_forward_v2(id(4), vip(1)),
        RouteDecisionV2::Blocked
    );
}

#[test]
fn retained_route_immediately_fails_over_when_relay_drops_v2_support() {
    let start = Instant::now();
    let mut router = TopologyRouter::new(id(1), vip(1));
    let relay_a_v2 = node(2, vec![link(1, 5.), link(4, 5.)]);
    let relay_b_v2 = node(3, vec![link(1, 30.), link(4, 30.)]);
    let dest = node(4, vec![link(2, 5.), link(3, 30.)]);

    // Initially relay A is cheaper and V2-capable, so it is selected.
    router.update_at(
        vec![relay_a_v2.clone(), relay_b_v2.clone(), dest.clone()],
        vec![link(2, 5.), link(3, 30.)],
        start,
    );
    assert_eq!(router.routes()[&id(4)].next_hop_node_id, id(2));
    assert!(router.routes()[&id(4)].all_hops_support_v2);

    // 1 second later (well inside hysteresis cooldown and with relay A still cheaper),
    // relay A stops advertising ForwardV2 support. Retained selection MUST immediately fail over
    // to V2-capable relay B instead of remaining stuck on incompatible relay A.
    let mut relay_a_legacy = relay_a_v2;
    relay_a_legacy.supports_forward_v2 = false;
    router.update_at(
        vec![relay_a_legacy, relay_b_v2, dest],
        vec![link(2, 5.), link(3, 30.)],
        start + Duration::from_secs(1),
    );
    let route = &router.routes()[&id(4)];
    assert!(route.available);
    assert!(route.all_hops_support_v2);
    assert_eq!(route.next_hop_node_id, id(3));
    assert!(matches!(
        router.resolve_forward_v2(id(4), vip(1)),
        RouteDecisionV2::Forward { next_hop, header_v2: Some(_), header_v1: None } if next_hop == id(3)
    ));
}
