use mesh::proto::node_record::NodeId;
use mesh::proto::gossip::{compute_missing_for_remote, compute_pull, GossipDigest};

fn id(v: u8) -> NodeId {
    let mut n = [0_u8; 32];
    n[0] = v;
    NodeId(n)
}

#[test]
fn pull_unknown_and_newer_records() {
    let local = vec![
        GossipDigest {
            node_id: id(1),
            epoch: 1,
            ts_ms: 10,
        },
        GossipDigest {
            node_id: id(2),
            epoch: 1,
            ts_ms: 10,
        },
    ];
    let remote = vec![
        GossipDigest {
            node_id: id(1),
            epoch: 1,
            ts_ms: 11,
        },
        GossipDigest {
            node_id: id(2),
            epoch: 1,
            ts_ms: 9,
        },
        GossipDigest {
            node_id: id(3),
            epoch: 1,
            ts_ms: 1,
        },
    ];

    let pull = compute_pull(&remote, &local);
    assert_eq!(pull.want, vec![id(1), id(3)]);
}

#[test]
fn missing_for_remote_detects_absent_nodes() {
    let local = vec![
        GossipDigest {
            node_id: id(1),
            epoch: 1,
            ts_ms: 1,
        },
        GossipDigest {
            node_id: id(2),
            epoch: 1,
            ts_ms: 1,
        },
        GossipDigest {
            node_id: id(3),
            epoch: 1,
            ts_ms: 1,
        },
    ];
    let remote = vec![GossipDigest {
        node_id: id(1),
        epoch: 1,
        ts_ms: 1,
    }];

    let missing = compute_missing_for_remote(&remote, &local);
    assert_eq!(missing.len(), 2);
    assert!(missing.contains(&id(2)));
    assert!(missing.contains(&id(3)));
}

#[test]
fn missing_for_remote_includes_all_local_nodes() {
    let local = vec![
        GossipDigest {
            node_id: id(1),
            epoch: 1,
            ts_ms: 1,
        },
        GossipDigest {
            node_id: id(2),
            epoch: 1,
            ts_ms: 1,
        },
    ];
    let remote: Vec<GossipDigest> = vec![];

    let missing = compute_missing_for_remote(&remote, &local);
    assert_eq!(missing.len(), 2);
    assert!(missing.contains(&id(1)));
    assert!(missing.contains(&id(2)));
}
