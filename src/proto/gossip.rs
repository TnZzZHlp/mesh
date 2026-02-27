use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::proto::node_record::{NodeId, NodeRecord};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GossipDigest {
    pub node_id: NodeId,
    pub epoch: u64,
    pub ts_ms: u64,
}

impl GossipDigest {
    pub fn is_newer_than(&self, old: &Self) -> bool {
        (self.epoch, self.ts_ms) > (old.epoch, old.ts_ms)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GossipPush {
    pub records: Vec<NodeRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GossipPull {
    pub want: Vec<NodeId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GossipSync {
    pub digests: Vec<GossipDigest>,
    pub push_hint: u16,
}

pub fn records_to_digests(records: &[NodeRecord]) -> Vec<GossipDigest> {
    records.iter().map(NodeRecord::digest).collect()
}

pub fn compute_pull(remote: &[GossipDigest], local: &[GossipDigest]) -> GossipPull {
    let local_map = digest_map(local);
    let mut want = Vec::new();

    for remote_digest in remote {
        let should_pull = match local_map.get(&remote_digest.node_id) {
            Some(local_digest) => remote_digest.is_newer_than(local_digest),
            None => true,
        };

        if should_pull {
            want.push(remote_digest.node_id);
        }
    }

    GossipPull { want }
}

pub fn compute_missing_for_remote(remote: &[GossipDigest], local: &[GossipDigest]) -> Vec<NodeId> {
    let remote_map = digest_map(remote);
    local
        .iter()
        .filter(|d| !remote_map.contains_key(&d.node_id))
        .map(|d| d.node_id)
        .collect()
}

fn digest_map(digests: &[GossipDigest]) -> HashMap<NodeId, GossipDigest> {
    let mut map = HashMap::with_capacity(digests.len());
    for digest in digests {
        map.insert(digest.node_id, *digest);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
