mod dynamic_daemon;
mod paths;
mod static_daemon;
mod onboarding;
mod web_panel;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use mesh_bootstrap::{serve_bootstrap_iroh, serve_bootstrap_tcp};
use mesh_control::{serve_control_rpc, ControlClient, ControlStore};
use mesh_protocol::{DeviceIdentity, MemberRole, NodeId, DEFAULT_INNER_MTU};
use mesh_relay::{RelayConfig, RelayServer};
use mesh_transport::{
    build_server_config, hybrid_pq_crypto_provider, NetworkCa, ALPN_MESH_RELAY,
};
use mesh_tun::check_local_route_conflict;
use tracing::info;

use crate::dynamic_daemon::{join_network, run_dynamic_daemon, DynamicDaemonArgs, NodeNetworkState};
use crate::paths::{
    default_data_dir, default_db_path, default_identity_path, default_state_path,
    detect_primary_ipv4, ensure_identity,
};
use crate::static_daemon::{run_static_daemon, StaticDaemonConfig};
use crate::web_panel::{run_web_panel, WebPanelArgs};

#[derive(Parser)]
#[command(
    name = "mesh",
    version,
    about = "Rust multipath L3 private mesh networking tool (v0.1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// One-command turnkey mode: auto-create files in OS data dir, create/reuse network,
    /// start controller + bootstrap, auto-approve self, and bring up TUN
    Host {
        /// Overlay IPv4 CIDR (used when creating a network on first run)
        #[arg(long, default_value = "10.203.0.0/24")]
        cidr: String,
        /// Public/LAN IP to advertise to joining peers (auto-detected if omitted)
        #[arg(long)]
        advertise_ip: Option<IpAddr>,
        #[arg(long, default_value_t = 8443)]
        control_port: u16,
        #[arg(long, default_value_t = 8444)]
        bootstrap_port: u16,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 4433)]
        quic_port: u16,
        #[arg(long, default_value_t = 4434)]
        tcp_port: u16,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin_listen: SocketAddr,
        #[arg(long)]
        nickname: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// One-command client join: auto-create identity in OS data dir, discover host via Iroh
    /// (embedded in Network ID), request join, wait for approval, and bring up TUN
    Join {
        /// Shareable Network ID (`mesh1-...`) printed by `mesh host`
        network_id: String,
        /// Optional manual fallback bootstrap address (`<host-ip>:8444`) if Iroh is unavailable
        #[arg(long)]
        bootstrap: Option<SocketAddr>,
        #[arg(long)]
        nickname: Option<String>,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 4433)]
        quic_port: u16,
        #[arg(long, default_value_t = 4434)]
        tcp_port: u16,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin_listen: SocketAddr,
        #[arg(long)]
        advertise_ip: Option<IpAddr>,
        /// Exit after submitting join request instead of waiting and starting TUN
        #[arg(long)]
        no_wait: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Shortcut: list pending & approved members on this host's default network
    Pending {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Shortcut: approve a joining Node ID on this host's default network
    Approve {
        node_id: NodeId,
        #[arg(long)]
        fixed_ip: Option<Ipv4Addr>,
        #[arg(long)]
        relay: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Shortcut: revoke a member Node ID on this host's default network
    Revoke {
        node_id: NodeId,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Manage this device's long-term Ed25519 identity
    Identity {
        #[command(subcommand)]
        action: IdentityCmd,
    },
    /// Network administration (create, join, leave)
    Network {
        #[command(subcommand)]
        action: NetworkCmd,
    },
    /// Member listing, approval, and revocation on controller SQLite DB
    Member {
        #[command(subcommand)]
        action: MemberCmd,
    },
    /// Peer diagnostics from local daemon
    Peer {
        #[command(subcommand)]
        action: PeerCmd,
    },
    /// Path diagnostics from local daemon
    Path {
        #[command(subcommand)]
        action: PathCmd,
    },
    /// Subnet route management and inspection
    Route {
        #[command(subcommand)]
        action: RouteCmd,
    },
    /// Run the controller HTTPS (TLS 1.3 + X25519MLKEM768) + bootstrap server
    Controller {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,
        #[arg(long, default_value = "0.0.0.0:8444")]
        bootstrap_listen: SocketAddr,
        #[arg(long)]
        advertise_url: Option<String>,
    },
    /// Run an authenticated single-hop TCP rendezvous relay
    Relay {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: String,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long, default_value = "0.0.0.0:4435")]
        listen: SocketAddr,
        #[arg(long, default_value_t = 64)]
        max_sessions: usize,
    },
    /// Run the L3 multipath data-plane daemon
    Daemon {
        #[command(subcommand)]
        mode: DaemonCmd,
    },
    /// Generate a static CA + two-node M0 test config pair
    GenStaticPair {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "10.203.0.11")]
        ip_a: Ipv4Addr,
        #[arg(long, default_value = "10.203.0.141")]
        ip_b: Ipv4Addr,
        #[arg(long, default_value = "10.200.0.1")]
        underlay_a: Ipv4Addr,
        #[arg(long, default_value = "10.200.0.2")]
        underlay_b: Ipv4Addr,
    },
    /// Run the Vue 3 Web Admin Panel (mandatory first-time Passkey / WebAuthn binding)
    Web {
        #[arg(long, default_value = "127.0.0.1:19480")]
        listen: SocketAddr,
        /// WebAuthn Relying Party ID (domain name, e.g. 'localhost' or 'mesh.example.com')
        #[arg(long, default_value = "localhost")]
        rp_id: String,
        /// WebAuthn expected browser Origin (e.g. 'http://localhost:19480' or 'https://mesh.example.com')
        #[arg(long)]
        rp_origin: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:19400")]
        daemon_admin: SocketAddr,
        #[arg(long)]
        static_dir: Option<PathBuf>,
    },
    /// Run diagnostics (OS data dir, route conflicts, hybrid PQ KEX provider, MTU)
    Doctor {
        #[arg(long, default_value = "10.203.0.0/24")]
        cidr: String,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Show {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum NetworkCmd {
    Qr(onboarding::QrArgs),
    /// Create a new network in the controller database and print its Network ID
    Create {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value = "10.203.0.0/24")]
        cidr: String,
        #[arg(long)]
        mtu: Option<u16>,
    },
    /// Bootstrap and submit a signed join request to a network
    Join {
        #[arg(long)]
        network_id: String,
        #[arg(long)]
        bootstrap_addr: Option<SocketAddr>,
        #[arg(long)]
        manifest_file: Option<PathBuf>,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        nickname: Option<String>,
    },
    /// Remove local persisted network state
    Leave {
        #[arg(long)]
        state: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum MemberCmd {
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
    },
    Approve {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        node_id: NodeId,
        #[arg(long)]
        fixed_ip: Option<Ipv4Addr>,
        #[arg(long)]
        relay: bool,
    },
    Revoke {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        node_id: NodeId,
    },
}

#[derive(Subcommand)]
enum PeerCmd {
    List {
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum PathCmd {
    Show {
        peer: String,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum RouteCmd {
    Approve {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        cidr: String,
        #[arg(long)]
        gateway: NodeId,
        #[arg(long)]
        snat: bool,
    },
    List {
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum DaemonCmd {
    /// Run full M1/M2 dynamic daemon backed by controller HTTPS & cached state
    Run {
        #[arg(long)]
        no_relay: bool,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 4433)]
        quic_port: u16,
        #[arg(long, default_value_t = 4434)]
        tcp_port: u16,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin_listen: SocketAddr,
        #[arg(long, default_value_t = 10)]
        poll_secs: u64,
        #[arg(long)]
        advertise_ip: Option<IpAddr>,
        #[arg(long)]
        per_flow_fallback: bool,
        #[arg(long)]
        skip_conflict_check: bool,
    },
    /// Run M0 static-config multipath daemon (TUN + QUIC + TCP + EED scheduler)
    Static {
        #[arg(long)]
        config: PathBuf,
    },
}

fn resolve_default_network_uuid(store: &ControlStore, explicit: Option<String>) -> Result<String> {
    match explicit {
        Some(u) => Ok(u),
        None => store
            .list_network_uuids()?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no network in database; run `mesh host` or `mesh network create` first")),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Host {
            cidr,
            advertise_ip,
            control_port,
            bootstrap_port,
            tun_name,
            quic_port,
            tcp_port,
            admin_listen,
            nickname,
            data_dir,
        } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            std::fs::create_dir_all(&dir)?;
            let id_path = dir.join("identity.pem");
            let db_path = dir.join("control.db");
            let state_path = dir.join("network.json");

            let identity = ensure_identity(&id_path)?;
            let store = ControlStore::open(&db_path)?;

            // Reuse existing network or automatically create one on first run
            let (net_id, uuid_hex) = match store.list_network_uuids()?.into_iter().next() {
                Some(existing_uuid) => (store.get_network_id(&existing_uuid)?, existing_uuid),
                None => {
                    let created = store.create_network(&cidr, None, [0u8; 32])?;
                    (created.network_id, created.network_uuid_hex)
                }
            };

            // Auto-register and auto-approve self as the first member + admin
            let nick = nickname.or_else(|| Some("host".into()));
            let (my_ip, _rev) = store.ensure_member_approved(
                &uuid_hex,
                &identity,
                nick,
                vec![MemberRole::Member, MemberRole::Admin],
            )?;

            let adv_ip = advertise_ip.unwrap_or_else(|| detect_primary_ipv4(&tun_name));
            let https_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), control_port);
            let bs_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bootstrap_port);
            let adv_control_addr = SocketAddr::new(adv_ip, control_port);
            let adv_bs_addr = SocketAddr::new(adv_ip, bootstrap_port);
            let adv_url = format!("mesh://{adv_control_addr}");

            let (srv_tls, spki) = store.build_controller_tls(&uuid_hex)?;
            let manifest = store.build_bootstrap_manifest(&uuid_hex, vec![adv_url.clone()], spki)?;
            let iroh_secret = store.iroh_bootstrap_secret(&uuid_hex)?;

            // Start Iroh first-time bootstrap responder and embed its EndpointId into NetworkId
            let (net_id, _iroh_handle) = match serve_bootstrap_iroh(iroh_secret, manifest.clone()).await {
                Ok((ep_id, h)) => {
                    let updated = store.update_bootstrap_endpoint(&uuid_hex, ep_id)?;
                    (updated, Some(h))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Iroh bootstrap unavailable; falling back to manual --bootstrap");
                    (net_id, None)
                }
            };

            let (_ctrl_addr, _ctrl_handle) =
                serve_control_rpc(https_listen, srv_tls, store.clone()).await?;
            let (_bs_addr, _bs_handle) = serve_bootstrap_tcp(bs_listen, manifest).await?;
            store.set_control_url(&uuid_hex, &adv_url)?;

            // Save/update local state so `run_dynamic_daemon` connects directly to local controller
            let local_control_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), control_port);
            let mut st = NodeNetworkState::load(&state_path).unwrap_or(NodeNetworkState {
                network_id: net_id.encode(),
                control_addr: local_control_addr,
                control_cert_spki_sha256_hex: hex::encode(spki),
                virtual_ip: None,
                leaf_cert_der_hex: None,
                ca_cert_der_hex: None,
                cached_snapshot: None,
                max_revision: 0,
            });
            st.network_id = net_id.encode();
            st.control_addr = local_control_addr;
            st.control_cert_spki_sha256_hex = hex::encode(spki);
            st.save(&state_path)?;

            println!("============================================================");
            println!("  Mesh Host Ready (TLS 1.3 + X25519MLKEM768)");
            println!("============================================================");
            println!("  Data Dir:     {}", dir.display());
            println!("  Host Node ID: {}", identity.node_id());
            println!("  Virtual IP:   {my_ip}");
            println!("  Network ID:   {net_id}");
            println!();
            println!("  On another device, run (zero IP/port needed via Iroh):");
            println!("    mesh join {net_id}");
            println!("  (Manual fallback: mesh join {net_id} --bootstrap {adv_bs_addr})");
            println!();
            println!("  Then approve it on this host with:");
            println!("    mesh approve <PEER_NODE_ID>");
            println!("============================================================");

            run_dynamic_daemon(DynamicDaemonArgs {
                identity_path: id_path,
                state_path,
                tun_name,
                quic_port,
                tcp_port,
                admin_listen,
                poll_secs: 5,
                advertise_ip,
                per_flow_fallback: false,
                allow_relay: true,
                skip_conflict_check: false,
            })
            .await?;
        }
        Commands::Join {
            network_id,
            bootstrap,
            nickname,
            tun_name,
            quic_port,
            tcp_port,
            admin_listen,
            advertise_ip,
            no_wait,
            data_dir,
        } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            std::fs::create_dir_all(&dir)?;
            let id_path = dir.join("identity.pem");
            let state_path = dir.join("network.json");

            let identity = ensure_identity(&id_path)?;
            join_network(
                &id_path,
                &state_path,
                &network_id,
                bootstrap,
                None,
                nickname,
            )
            .await?;

            if no_wait {
                return Ok(());
            }

            // Automatically wait until the host approves this Node ID, then start TUN immediately!
            let state = NodeNetworkState::load(&state_path)?;
            let net_id = mesh_protocol::NetworkId::decode(&state.network_id)?;
            let uuid_hex = hex::encode(net_id.network_uuid);
            let client = ControlClient::new(state.control_addr, state.spki_sha256()?)?;

            println!(
                "Waiting for host approval... (on host, run: mesh approve {})",
                identity.node_id()
            );
            loop {
                match client.issue_or_renew_credentials(&uuid_hex, &identity).await {
                    Ok((bundle, ip)) => {
                        let mut st = NodeNetworkState::load(&state_path)?;
                        st.virtual_ip = Some(ip);
                        st.leaf_cert_der_hex = Some(hex::encode(bundle.leaf_cert_der.as_ref()));
                        st.ca_cert_der_hex = Some(hex::encode(bundle.ca_cert_der.as_ref()));
                        st.save(&state_path)?;
                        println!("Approved! Assigned Virtual IP: {ip}. Starting TUN daemon...");
                        break;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }

            run_dynamic_daemon(DynamicDaemonArgs {
                identity_path: id_path,
                state_path,
                tun_name,
                quic_port,
                tcp_port,
                admin_listen,
                poll_secs: 5,
                advertise_ip,
                per_flow_fallback: false,
                allow_relay: true,
                skip_conflict_check: false,
            })
            .await?;
        }
        Commands::Pending { data_dir } => {
            let db = data_dir.map(|d| d.join("control.db")).unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let reqs = store.list_join_requests(&uuid)?;
            println!("{:<14} {:<10} {:<16} {}", "NODE_SHORT", "STATUS", "NICKNAME", "NODE_ID");
            for r in reqs {
                println!(
                    "{:<14} {:<10} {:<16} {}",
                    r.node_id.short_hex(),
                    r.status,
                    r.nickname.unwrap_or_else(|| "-".into()),
                    r.node_id
                );
            }
        }
        Commands::Approve {
            node_id,
            fixed_ip,
            relay,
            data_dir,
        } => {
            let db = data_dir.map(|d| d.join("control.db")).unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let mut roles = vec![MemberRole::Member];
            if relay {
                roles.push(MemberRole::Relay);
            }
            let (ip, rev) = store.approve_member(&uuid, &node_id, roles, fixed_ip)?;
            println!("Approved {node_id} -> {ip} (revision {rev})");
        }
        Commands::Revoke { node_id, data_dir } => {
            let db = data_dir.map(|d| d.join("control.db")).unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let rev = store.revoke_member(&uuid, &node_id)?;
            println!("Revoked {node_id} (revision {rev})");
        }
        Commands::Identity { action } => match action {
            IdentityCmd::Init { path } => {
                let p = path.unwrap_or_else(default_identity_path);
                let id = ensure_identity(&p)?;
                println!("Node ID: {}", id.node_id());
                println!("Identity key ready at {} (mode 0600 on Unix)", p.display());
            }
            IdentityCmd::Show { path } => {
                let p = path.unwrap_or_else(default_identity_path);
                let id = ensure_identity(&p)?;
                println!("Node ID: {}", id.node_id());
                println!("Short:   {}", id.node_id().short_hex());
                println!("Path:    {}", p.display());
            }
        },
        Commands::Network { action } => match action {
            NetworkCmd::Qr(args) => onboarding::print_qr(args)?,
            NetworkCmd::Create { db, cidr, mtu } => {
                let db_path = db.unwrap_or_else(default_db_path);
                if let Some(parent) = db_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let store = ControlStore::open(&db_path)?;
                let created = store.create_network(&cidr, mtu, [0u8; 32])?;
                println!("Network ID:   {}", created.network_id);
                println!("Network UUID: {}", created.network_uuid_hex);
                println!("CIDR:         {}", created.cidr);
                println!("Inner MTU:    {}", created.inner_mtu);
                println!("Database:     {}", db_path.display());
            }
            NetworkCmd::Join {
                network_id,
                bootstrap_addr,
                manifest_file,
                identity,
                state,
                nickname,
            } => {
                let id_path = identity.unwrap_or_else(default_identity_path);
                let st_path = state.unwrap_or_else(default_state_path);
                let _ = ensure_identity(&id_path)?;
                join_network(
                    &id_path,
                    &st_path,
                    &network_id,
                    bootstrap_addr,
                    manifest_file,
                    nickname,
                )
                .await?;
            }
            NetworkCmd::Leave { state } => {
                let st_path = state.unwrap_or_else(default_state_path);
                if st_path.exists() {
                    std::fs::remove_file(&st_path)?;
                    println!("Removed local network state {}", st_path.display());
                } else {
                    println!("No state file at {}", st_path.display());
                }
            }
        },
        Commands::Member { action } => match action {
            MemberCmd::List { db, network_uuid } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let reqs = store.list_join_requests(&uuid)?;
                println!("{:<14} {:<10} {:<16} {}", "NODE_SHORT", "STATUS", "NICKNAME", "NODE_ID");
                for r in reqs {
                    println!(
                        "{:<14} {:<10} {:<16} {}",
                        r.node_id.short_hex(),
                        r.status,
                        r.nickname.unwrap_or_else(|| "-".into()),
                        r.node_id
                    );
                }
            }
            MemberCmd::Approve {
                db,
                network_uuid,
                node_id,
                fixed_ip,
                relay,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let mut roles = vec![MemberRole::Member];
                if relay {
                    roles.push(MemberRole::Relay);
                }
                let (ip, rev) = store.approve_member(&uuid, &node_id, roles, fixed_ip)?;
                println!("Approved {node_id} -> {ip} (revision {rev})");
            }
            MemberCmd::Revoke {
                db,
                network_uuid,
                node_id,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let rev = store.revoke_member(&uuid, &node_id)?;
                println!("Revoked {node_id} (revision {rev})");
            }
        },
        Commands::Peer { action } => match action {
            PeerCmd::List { admin } => {
                let v = fetch_admin_json(admin, "/admin/peers").await?;
                println!(
                    "Local: {} ({})  MTU: {}",
                    v["local_ip"].as_str().unwrap_or("-"),
                    v["local_node_id"].as_str().unwrap_or("-"),
                    v["mtu"].as_u64().unwrap_or(0)
                );
                if let Some(peers) = v["peers"].as_array() {
                    println!("{:<12} {:<16} {:<8} {}", "NICK", "VIRTUAL_IP", "PATHS", "NODE_ID");
                    for p in peers {
                        let count = p["paths"].as_array().map(|a| a.len()).unwrap_or(0);
                        println!(
                            "{:<12} {:<16} {:<8} {}",
                            p["nickname"].as_str().unwrap_or("-"),
                            p["virtual_ip"].as_str().unwrap_or("-"),
                            count,
                            p["node_id"].as_str().unwrap_or("-")
                        );
                    }
                }
            }
        },
        Commands::Path { action } => match action {
            PathCmd::Show { peer, admin } => {
                let v = fetch_admin_json(admin, "/admin/peers").await?;
                let peers = v["peers"].as_array().cloned().unwrap_or_default();
                let target = peers.into_iter().find(|p| {
                    p["nickname"].as_str() == Some(peer.as_str())
                        || p["virtual_ip"].as_str() == Some(peer.as_str())
                        || p["node_id"]
                            .as_str()
                            .map(|s| s.starts_with(&peer))
                            .unwrap_or(false)
                });
                let Some(p) = target else {
                    return Err(anyhow!("peer '{peer}' not found"));
                };
                println!(
                    "Peer: {} ({}) {}",
                    p["nickname"].as_str().unwrap_or("-"),
                    p["virtual_ip"].as_str().unwrap_or("-"),
                    p["node_id"].as_str().unwrap_or("-")
                );
                let paths = p["paths"].as_array().cloned().unwrap_or_default();
                let total_tx: u64 = paths
                    .iter()
                    .map(|x| x["tx_bytes"].as_u64().unwrap_or(0))
                    .sum();
                println!(
                    "{:<4} {:<9} {:<4} {:<10} {:<22} {:<8} {:<8} {:<10} {:<10} {}",
                    "ID", "PROTO", "FAM", "STATE", "REMOTE", "RTT_MS", "MBPS", "TX_BYTES", "RX_BYTES", "SHARE"
                );
                for x in paths {
                    let tx = x["tx_bytes"].as_u64().unwrap_or(0);
                    let share = if total_tx > 0 {
                        format!("{:.1}%", (tx as f64 / total_tx as f64) * 100.0)
                    } else {
                        "0.0%".into()
                    };
                    println!(
                        "{:<4} {:<9} {:<4} {:<10} {:<22} {:<8.2} {:<8.2} {:<10} {:<10} {}",
                        x["path_id"].as_u64().unwrap_or(0),
                        x["identity"]["transport"].as_str().unwrap_or("-"),
                        x["identity"]["family"].as_str().unwrap_or("-"),
                        x["state"].as_str().unwrap_or("-"),
                        x["identity"]["remote_addr"].as_str().unwrap_or("-"),
                        x["rtt_ms"].as_f64().unwrap_or(0.0),
                        x["effective_mbps"].as_f64().unwrap_or(0.0),
                        tx,
                        x["rx_bytes"].as_u64().unwrap_or(0),
                        share
                    );
                }
            }
        },
        Commands::Route { action } => match action {
            RouteCmd::Approve {
                db,
                network_uuid,
                cidr,
                gateway,
                snat,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let rev = store.approve_route(&uuid, &cidr, &gateway, snat)?;
                println!("Approved route {cidr} via {gateway} (revision {rev})");
            }
            RouteCmd::List { admin } => {
                let v = fetch_admin_json(admin, "/admin/routes").await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        },
        Commands::Controller {
            db,
            network_uuid,
            listen,
            bootstrap_listen,
            advertise_url,
        } => {
            let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
            let uuid = resolve_default_network_uuid(&store, network_uuid)?;
            let (srv_tls, spki) = store.build_controller_tls(&uuid)?;
            let url = advertise_url.unwrap_or_else(|| format!("mesh://{listen}"));
            let manifest = store.build_bootstrap_manifest(&uuid, vec![url.clone()], spki)?;
            let iroh_secret = store.iroh_bootstrap_secret(&uuid)?;
            let iroh_handle = match serve_bootstrap_iroh(iroh_secret, manifest.clone()).await {
                Ok((ep_id, h)) => {
                    let net_id = store.update_bootstrap_endpoint(&uuid, ep_id)?;
                    info!(network_id = %net_id, "Iroh bootstrap enabled (clients can run `mesh join <NetworkId>`)");
                    Some(h)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Iroh bootstrap unavailable; manual --bootstrap still active");
                    None
                }
            };

            let (ctrl_addr, ctrl_handle) =
                serve_control_rpc(listen, srv_tls, store.clone()).await?;
            let (bs_addr, bs_handle) = serve_bootstrap_tcp(bootstrap_listen, manifest).await?;
            store.set_control_url(&uuid, &url)?;

            info!(
                %ctrl_addr,
                %bs_addr,
                advertise_url = %url,
                spki_sha256 = %hex::encode(spki),
                "controller ready (binary CBOR over TLS 1.3 + X25519MLKEM768)"
            );
            tokio::signal::ctrl_c().await?;
            ctrl_handle.abort();
            bs_handle.abort();
            if let Some(h) = iroh_handle {
                h.abort();
            }
        }
        Commands::Relay {
            db,
            network_uuid,
            identity,
            listen,
            max_sessions,
        } => {
            let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
            let id = ensure_identity(&identity.unwrap_or_else(default_identity_path))?;
            let cert_bundle = store.issue_member_cert(&network_uuid, &id)?;
            let signer_pk = store.snapshot_signer_pubkey(&network_uuid)?;
            let uuid_bytes: [u8; 16] = hex::decode(&network_uuid)?
                .try_into()
                .map_err(|_| anyhow!("invalid network_uuid hex"))?;
            let outer_tls = build_server_config(&cert_bundle, ALPN_MESH_RELAY)?;

            let relay = RelayServer::new(
                RelayConfig {
                    relay_node_id: id.node_id(),
                    allowed_network_uuid: uuid_bytes,
                    ticket_signer_pubkey: signer_pk,
                    max_active_sessions: max_sessions,
                    rendezvous_timeout: Duration::from_secs(15),
                },
                outer_tls,
            );
            let (addr, handle) = relay.listen(listen).await?;
            info!(%addr, node_id = %id.node_id().short_hex(), "single-hop TCP rendezvous relay listening");
            tokio::signal::ctrl_c().await?;
            handle.abort();
        }
        Commands::Daemon { mode } => match mode {
            DaemonCmd::Run {
                no_relay,
                identity,
                state,
                tun_name,
                quic_port,
                tcp_port,
                admin_listen,
                poll_secs,
                advertise_ip,
                per_flow_fallback,
                skip_conflict_check,
            } => {
                run_dynamic_daemon(DynamicDaemonArgs {
                    allow_relay: !no_relay,
                    identity_path: identity.unwrap_or_else(default_identity_path),
                    state_path: state.unwrap_or_else(default_state_path),
                    tun_name,
                    quic_port,
                    tcp_port,
                    admin_listen,
                    poll_secs,
                    advertise_ip,
                    per_flow_fallback,
                    skip_conflict_check,
                })
                .await?;
            }
            DaemonCmd::Static { config } => {
                let raw = std::fs::read_to_string(&config)
                    .with_context(|| format!("read config {:?}", config))?;
                let cfg: StaticDaemonConfig = serde_json::from_str(&raw)?;
                run_static_daemon(cfg).await?;
            }
        },
        Commands::GenStaticPair {
            out_dir,
            ip_a,
            ip_b,
            underlay_a,
            underlay_b,
        } => {
            std::fs::create_dir_all(&out_dir)?;
            let ca = NetworkCa::generate("static-m0")?;
            let id_a = DeviceIdentity::generate();
            let id_b = DeviceIdentity::generate();
            let key_a_path = out_dir.join("node-a.pem");
            let key_b_path = out_dir.join("node-b.pem");
            write_restricted_file(&key_a_path, id_a.to_pkcs8_pem()?.as_bytes())?;
            write_restricted_file(&key_b_path, id_b.to_pkcs8_pem()?.as_bytes())?;

            let cfg_a = StaticDaemonConfig {
                tun_name: "mesh0".into(),
                virtual_ip: ip_a,
                prefix_len: 24,
                mtu: DEFAULT_INNER_MTU,
                quic_listen: SocketAddr::new(underlay_a.into(), 4433),
                tcp_listen: SocketAddr::new(underlay_a.into(), 4434),
                admin_listen: "127.0.0.1:19401".parse().unwrap(),
                skip_conflict_check: false,
                per_flow_fallback: false,
                ca_cert_pem: ca.cert_pem().to_string(),
                ca_key_pem: ca.key_pem().to_string(),
                identity_key_path: key_a_path,
                peers: vec![static_daemon::StaticPeerConfig {
                    nickname: "B".into(),
                    node_id: id_b.node_id(),
                    virtual_ip: ip_b,
                    quic_addr: Some(SocketAddr::new(underlay_b.into(), 4433)),
                    tcp_addr: Some(SocketAddr::new(underlay_b.into(), 4434)),
                    subnets: vec![],
                }],
            };
            let cfg_b = StaticDaemonConfig {
                tun_name: "mesh0".into(),
                virtual_ip: ip_b,
                prefix_len: 24,
                mtu: DEFAULT_INNER_MTU,
                quic_listen: SocketAddr::new(underlay_b.into(), 4433),
                tcp_listen: SocketAddr::new(underlay_b.into(), 4434),
                admin_listen: "127.0.0.1:19402".parse().unwrap(),
                skip_conflict_check: false,
                per_flow_fallback: false,
                ca_cert_pem: ca.cert_pem().to_string(),
                ca_key_pem: ca.key_pem().to_string(),
                identity_key_path: key_b_path,
                peers: vec![static_daemon::StaticPeerConfig {
                    nickname: "A".into(),
                    node_id: id_a.node_id(),
                    virtual_ip: ip_a,
                    quic_addr: Some(SocketAddr::new(underlay_a.into(), 4433)),
                    tcp_addr: Some(SocketAddr::new(underlay_a.into(), 4434)),
                    subnets: vec![],
                }],
            };

            let path_a = out_dir.join("node-a.json");
            let path_b = out_dir.join("node-b.json");
            std::fs::write(&path_a, serde_json::to_string_pretty(&cfg_a)?)?;
            std::fs::write(&path_b, serde_json::to_string_pretty(&cfg_b)?)?;
            println!("Generated static M0 pair in {}:", out_dir.display());
            println!("  Node A ({}) -> {}", id_a.node_id().short_hex(), path_a.display());
            println!("  Node B ({}) -> {}", id_b.node_id().short_hex(), path_b.display());
        }
        Commands::Web {
            listen,
            rp_id,
            rp_origin,
            data_dir,
            daemon_admin,
            static_dir,
        } => {
            let origin = rp_origin.unwrap_or_else(|| format!("http://{rp_id}:{}", listen.port()));
            run_web_panel(WebPanelArgs {
                listen,
                rp_id,
                rp_origin: origin,
                data_dir: data_dir.unwrap_or_else(default_data_dir),
                daemon_admin,
                static_dir,
            })
            .await?;
        }
        Commands::Doctor { cidr } => {
            println!("=== mesh doctor (v0.1) ===");
            println!("Default OS data dir: {}", default_data_dir().display());
            let provider = hybrid_pq_crypto_provider();
            let kx_names: Vec<String> = provider
                .kx_groups
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect();
            println!("TLS KEX groups: {:?} (hybrid PQ strictly enforced)", kx_names);
            println!("Default inner MTU: {} bytes", DEFAULT_INNER_MTU);
            let parsed: ipnet::Ipv4Net = cidr.parse()?;
            match check_local_route_conflict(parsed, None) {
                Ok(()) => println!("Route conflict check ({cidr}): OK (no overlap with local interfaces)"),
                Err(e) => println!("Route conflict check ({cidr}): CONFLICT -> {e}"),
            }
        }
    }
    Ok(())
}

pub(crate) async fn fetch_admin_json(admin: SocketAddr, path: &str) -> Result<serde_json::Value> {
    let stream = tokio::net::TcpStream::connect(admin)
        .await
        .with_context(|| format!("connect local daemon admin API at {admin}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", "127.0.0.1")
        .body(Empty::<bytes::Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(serde_json::from_slice(&body)?)
}

fn write_restricted_file(path: &PathBuf, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
