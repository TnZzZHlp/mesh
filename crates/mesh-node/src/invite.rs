use anyhow::{Result, ensure};
use mesh_protocol::NetworkId;
use std::net::SocketAddr;

pub fn join_uri(network: &NetworkId, bootstrap: Option<SocketAddr>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("network_id", &network.encode());
    if let Some(addr) = bootstrap {
        query.append_pair("bootstrap", &addr.to_string());
    }
    format!("mesh://join?{}", query.finish())
}

pub fn parse_invite(input: &str) -> Result<(NetworkId, Option<SocketAddr>)> {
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
                bootstrap = Some(crate::parse_control_addr(&value)?);
            }
            _ => {}
        }
    }
    Ok((
        network.ok_or_else(|| anyhow::anyhow!("missing NetworkId"))?,
        bootstrap,
    ))
}
