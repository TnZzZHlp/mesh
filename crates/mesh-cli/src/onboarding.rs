use crate::{default_db_path, resolve_default_network_uuid};
use anyhow::{Result, ensure};
use mesh_control::ControlStore;
use mesh_protocol::{NetworkId, SignedBootstrapManifest};
use qrcode::{QrCode, render::unicode};
use std::{net::SocketAddr, path::PathBuf};

#[derive(clap::Args)]
pub struct QrArgs {
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long, help = "Network UUID or Network ID")]
    network: Option<String>,
    #[arg(long)]
    bootstrap: Option<SocketAddr>,
    #[arg(long)]
    manifest_out: Option<PathBuf>,
    #[arg(
        long,
        requires = "manifest_out",
        help = "Reachable controller IP:port (not bootstrap)"
    )]
    control_addr: Option<SocketAddr>,
}

pub fn manifest(
    store: &ControlStore,
    uuid: &str,
    addr: Option<SocketAddr>,
) -> Result<Option<SignedBootstrapManifest>> {
    let addr = match addr {
        Some(addr) => addr,
        None => {
            let Some(url) = store.control_url(uuid)? else {
                return Ok(None);
            };
            mesh_node::parse_control_addr(&url)?
        }
    };
    if addr.ip().is_unspecified() || addr.ip().is_loopback() || addr.port() == 0 {
        return Ok(None);
    }
    let (_, pin) = store.build_controller_tls(uuid)?;
    Ok(Some(store.build_bootstrap_manifest(
        uuid,
        vec![format!("mesh://{addr}")],
        pin,
    )?))
}

pub fn print_qr(args: QrArgs) -> Result<()> {
    let store = ControlStore::open(args.db.unwrap_or_else(default_db_path))?;
    let requested = args.network.as_deref().map(NetworkId::decode).transpose();
    let uuid = match &requested {
        Ok(Some(id)) => hex::encode(id.network_uuid),
        _ => resolve_default_network_uuid(&store, args.network)?,
    };
    let id = store.get_network_id(&uuid)?;
    if let Ok(Some(expected)) = requested {
        ensure!(id == expected, "Network ID mismatch");
    }
    let uri = mesh_node::join_uri(&id, args.bootstrap);
    let qr = QrCode::new(&uri)?;
    if let Some(path) = args.manifest_out {
        let signed = manifest(&store, &uuid, args.control_addr)?
            .ok_or_else(|| anyhow::anyhow!("provide a reachable --control-addr IP:port"))?;
        let bytes = serde_json::to_vec_pretty(&signed)?;
        std::io::Write::write_all(&mut std::fs::File::create_new(path)?, &bytes)?;
    }
    println!(
        "{}\n{uri}",
        qr.render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build()
    );
    Ok(())
}
