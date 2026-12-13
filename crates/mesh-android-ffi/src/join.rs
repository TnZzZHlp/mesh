use crate::{MeshError, runtime, validate_paths};
use anyhow::{Result, ensure};
use mesh_protocol::NetworkId;
use std::net::SocketAddr;

#[derive(uniffi::Record)]
pub struct JoinResult {
    pub request_id: String,
    pub node_id: String,
    pub status: String,
    pub control_addr: String,
}

fn parse_invite(input: &str) -> Result<(NetworkId, Option<SocketAddr>)> {
    let Some(query) = input.trim().strip_prefix("mesh://join?") else {
        return Ok((NetworkId::decode(input)?, None));
    };
    let mut network = None;
    let mut bootstrap = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "network_id" | "networkId" | "id" | "network" => {
                ensure!(network.is_none(), "duplicate NetworkId");
                network = Some(NetworkId::decode(&value)?);
            }
            "bootstrap" | "bootstrap_addr" => {
                ensure!(bootstrap.is_none(), "duplicate bootstrap address");
                bootstrap = Some(mesh_node::parse_control_addr(&value)?);
            }
            _ => {}
        }
    }
    Ok((
        network.ok_or_else(|| anyhow::anyhow!("missing NetworkId"))?,
        bootstrap,
    ))
}

#[uniffi::export]
pub fn join_network(
    identity_path: String,
    state_path: String,
    invite: String,
    manifest_path: Option<String>,
    nickname: Option<String>,
) -> Result<JoinResult, MeshError> {
    validate_paths(&identity_path, &state_path)?;
    let (network, bootstrap) = parse_invite(&invite)?;
    let rec = runtime()?.block_on(mesh_node::join_network(
        identity_path.as_ref(),
        state_path.as_ref(),
        &network.encode(),
        if manifest_path.is_some() {
            None
        } else {
            bootstrap
        },
        manifest_path.map(Into::into),
        nickname,
    ))?;
    Ok(JoinResult {
        request_id: rec.request_id,
        node_id: rec.node_id.to_hex(),
        status: rec.status,
        control_addr: rec.control_addr.to_string(),
    })
}

#[cfg(test)]
#[test]
fn invites() {
    let root = mesh_protocol::DeviceIdentity::generate();
    let net = NetworkId::new_random(
        mesh_protocol::RootKeyFingerprint::from_verifying_key(&root.verifying_key()),
        [1; 32],
    );
    let id = net.encode();
    assert_eq!(parse_invite(&id).unwrap(), (net, None));
    assert_eq!(
        parse_invite(&format!(
            "mesh://join?network_id={id}&bootstrap=127.0.0.1%3A123"
        ))
        .unwrap(),
        (net, Some("127.0.0.1:123".parse().unwrap()))
    );
    assert!(parse_invite("mesh://join?id=abc").is_err());
    assert!(parse_invite(&format!("mesh://join?id={id}&network_id={id}")).is_err());
}
