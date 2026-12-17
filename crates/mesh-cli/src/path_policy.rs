use super::*;
use serde_json::{Value, json};

#[derive(clap::Args)]
pub struct Via {
    #[arg(
        long,
        value_delimiter = ',',
        required_unless_present = "direct",
        conflicts_with = "direct"
    )]
    pub via: Vec<String>,
    #[arg(long)]
    direct: bool,
}

#[derive(Subcommand)]
pub enum Policy {
    List,
    Set {
        #[arg(long)]
        src: NodeId,
        #[arg(long)]
        dst: NodeId,
        #[command(flatten)]
        path: Via,
    },
    Delete {
        #[arg(long)]
        src: NodeId,
        #[arg(long)]
        dst: NodeId,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct LocalPath {
    pub target: String,
    pub relays: Vec<String>,
}

pub async fn list(admin: SocketAddr) -> Result<Value> {
    let (peers, routes, overrides) = tokio::try_join!(
        fetch_admin_json(admin, "/admin/peers"),
        fetch_admin_json(admin, "/admin/topology"),
        fetch_admin_json(admin, "/admin/path-overrides"),
    )?;
    let mut routes: Vec<Value> = serde_json::from_value(routes)?;
    let members = peers["peers"].as_array().context("missing peers")?;
    for peer in members {
        if !routes.iter().any(|r| r["target"] == peer["node_id"]) {
            routes.push(json!({
                "target": peer["node_id"], "available": false, "hops": [],
                "mode": null, "manual_source": null, "cost_ms": null
            }));
        }
    }
    Ok(json!({"routes": routes, "local": overrides["local"]}))
}

pub async fn clear(admin: SocketAddr, target: &str) -> Result<serde_json::Value> {
    let encoded = target
        .bytes()
        .map(|b| format!("%{b:02X}"))
        .collect::<String>();
    admin_json(
        admin,
        &format!("/admin/path-overrides/{encoded}"),
        Method::DELETE,
        vec![],
    )
    .await
}

pub fn view(paths: &[mesh_protocol::PeerPathOverride]) -> Vec<serde_json::Value> {
    paths
        .iter()
        .map(|p| {
            json!({
                "src_node_id": p.src_node_id.to_hex(),
                "dst_node_id": p.dst_node_id.to_hex(),
                "relays": p.relays.iter().map(NodeId::to_hex).collect::<Vec<_>>()
            })
        })
        .collect()
}

pub fn apply(action: Policy, db: Option<PathBuf>, network_uuid: Option<String>) -> Result<()> {
    let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
    let uuid = resolve_default_network_uuid(&store, network_uuid)?;
    let revision = match action {
        Policy::List => {
            println!(
                "{}",
                serde_json::to_string_pretty(&view(&store.list_peer_path_overrides(&uuid)?))?
            );
            return Ok(());
        }
        Policy::Set { src, dst, path } => store.set_peer_path_override(
            &uuid,
            &src,
            &dst,
            path.via
                .iter()
                .map(|s| s.parse())
                .collect::<Result<Vec<_>, _>>()?,
        )?,
        Policy::Delete { src, dst } => store.delete_peer_path_override(&uuid, &src, &dst)?,
    };
    println!("revision {revision}");
    Ok(())
}
