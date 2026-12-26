mod advertisement;
mod dynamic_daemon;
mod exit;
mod upgrade;
use exit::ExitArgs;
mod onboarding;
mod path_policy;
mod paths;
mod ping;
mod static_daemon;
mod web_panel;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use advertisement::Advertisement;
use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use mesh_bootstrap::{BootstrapFeed, serve_live_iroh, serve_live_tcp};
use mesh_control::{ControlStore, serve_control_rpc};
use mesh_protocol::{DEFAULT_INNER_MTU, DeviceIdentity, MemberRole, NodeId};
use mesh_transport::{NetworkCa, hybrid_pq_crypto_provider};
use mesh_tun::check_local_route_conflict;
use tracing::info;

use crate::dynamic_daemon::{
    DynamicDaemonArgs, NodeNetworkState, join_network, run_dynamic_daemon,
};
use crate::paths::{
    default_data_dir, default_db_path, default_identity_path, default_state_path, ensure_identity,
};
use crate::static_daemon::{StaticDaemonConfig, run_static_daemon};
use crate::web_panel::{WebPanelArgs, run_web_panel};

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

#[derive(clap::Args)]
struct PathArgs {
    #[arg(
        long,
        help = "Declared relay upload bandwidth cap in Mbps for topology routing"
    )]
    relay_up_mbps: Option<f32>,
    #[arg(
        long,
        help = "Declared relay download bandwidth cap in Mbps for topology routing"
    )]
    relay_down_mbps: Option<f32>,
    #[arg(
        long,
        help = "Public/LAN IP to advertise to joining peers (auto-detected if omitted)"
    )]
    advertise_ip: Option<IpAddr>,
    #[arg(
        long,
        value_name = "CIDR",
        value_delimiter = ',',
        help = "Exclude local and remote peer path addresses; repeat or separate IPv4/IPv6 CIDRs with commas"
    )]
    exclude_cidr: Vec<ipnet::IpNet>,
}

#[derive(Subcommand)]
enum Commands {
    Upgrade(upgrade::admin::Args),
    Exit {
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
        #[command(subcommand)]
        action: exit::ExitCmd,
    },
    #[command(about = "Probe a mesh peer and report path diagnostics")]
    Ping(ping::Args),
    /// One-command turnkey mode: auto-create files in OS data dir, create/reuse network,
    /// start controller + bootstrap, auto-approve self, and bring up TUN
    Host {
        #[arg(long = "ipv4-pool", alias = "cidr", default_value = "10.203.0.0/24")]
        cidr: String,
        #[command(flatten)]
        paths: PathArgs,
        #[arg(
            long,
            help = "Controller IP or DNS name with port; repeat for multiple endpoints"
        )]
        advertise_url: Vec<String>,
        #[arg(long, help = "Disable cloud metadata and STUN discovery")]
        no_public_discovery: bool,
        #[arg(long, default_value_t = 19443)]
        control_port: u16,
        #[arg(long, default_value_t = 19444)]
        bootstrap_port: u16,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 19433)]
        quic_port: u16,
        #[arg(long, default_value_t = 19434)]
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
        #[command(flatten)]
        exit: ExitArgs,
        /// Shareable Network ID (`mesh1-...`) printed by `mesh host`
        network_id: String,
        /// Optional manual fallback bootstrap address (`<host-ip>:19444`) if Iroh is unavailable
        #[arg(long)]
        bootstrap: Option<SocketAddr>,
        #[arg(long)]
        nickname: Option<String>,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 19433)]
        quic_port: u16,
        #[arg(long, default_value_t = 19434)]
        tcp_port: u16,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin_listen: SocketAddr,
        #[command(flatten)]
        paths: PathArgs,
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
        #[arg(long = "ip", alias = "fixed-ip")]
        fixed_ips: Vec<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Shortcut: revoke a member Node ID on this host's default network
    Revoke {
        node_id: NodeId,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Shortcut: restore (un-revoke) a previously revoked member on this host's default network
    Restore {
        node_id: NodeId,
        #[arg(long = "ip", alias = "fixed-ip")]
        fixed_ips: Vec<String>,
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
        #[arg(long, default_value = "0.0.0.0:19443")]
        listen: SocketAddr,
        #[arg(long, default_value = "0.0.0.0:19444")]
        bootstrap_listen: SocketAddr,
        #[arg(
            long,
            help = "Controller IP or DNS name with port; repeat for multiple endpoints"
        )]
        advertise_url: Vec<String>,
        #[arg(long, help = "Disable cloud metadata and STUN discovery")]
        no_public_discovery: bool,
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
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long = "ipv4-pool", alias = "cidr")]
        ipv4_pools: Vec<String>,
        #[arg(long)]
        ipv6_rfc4193: bool,
        #[arg(long = "ipv6-pool", alias = "ipv6-cidr")]
        ipv6_pools: Vec<String>,
        #[arg(long)]
        mtu: Option<u16>,
    },
    /// Update inner MTU of an existing network (IPv6 requires >= 1280)
    SetMtu {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        mtu: u16,
    },
    /// Rename an existing network (empty name clears the display name)
    Rename {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        name: String,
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
        #[arg(long = "ip", alias = "fixed-ip")]
        fixed_ips: Vec<String>,
    },
    SetIps {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        node_id: NodeId,
        #[arg(long = "ip")]
        ips: Vec<String>,
    },
    Revoke {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        node_id: NodeId,
    },
    Restore {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        network_uuid: Option<String>,
        #[arg(long)]
        node_id: NodeId,
        #[arg(long = "ip", alias = "fixed-ip")]
        fixed_ips: Vec<String>,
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
    List {
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
    Set {
        target: String,
        #[command(flatten)]
        path: path_policy::Via,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
    Clear {
        target: String,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin: SocketAddr,
    },
    Policy {
        #[command(subcommand)]
        action: path_policy::Policy,
        #[arg(long, global = true)]
        db: Option<PathBuf>,
        #[arg(long, global = true)]
        network_uuid: Option<String>,
    },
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
        #[command(flatten)]
        exit: Box<ExitArgs>,
        #[arg(long)]
        no_relay: bool,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value = "mesh0")]
        tun_name: String,
        #[arg(long, default_value_t = 19433)]
        quic_port: u16,
        #[arg(long, default_value_t = 19434)]
        tcp_port: u16,
        #[arg(long, default_value = "127.0.0.1:19400")]
        admin_listen: SocketAddr,
        #[arg(long, default_value_t = 10)]
        poll_secs: u64,
        #[command(flatten)]
        paths: PathArgs,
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
            .ok_or_else(|| {
                anyhow!("no network in database; run `mesh host` or `mesh network create` first")
            }),
    }
}

fn resolve_unique_network_uuid(store: &ControlStore, explicit: Option<String>) -> Result<String> {
    match explicit {
        Some(u) => Ok(u),
        None => {
            let uuids = store.list_network_uuids()?;
            match uuids.as_slice() {
                [] => Err(anyhow!(
                    "no network in database; run `mesh host` or `mesh network create` first"
                )),
                [only] => Ok(only.clone()),
                many => Err(anyhow!(
                    "multiple networks exist in database ({}); please specify --network-uuid",
                    many.join(", ")
                )),
            }
        }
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

    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("MESH_RESCUE_DIR") {
        return upgrade::health::rescue(dir.into()).await;
    }
    let cli = Cli::parse();
    match cli.command {
        Commands::Upgrade(a) => upgrade::admin::run(a).await?,
        Commands::Host {
            cidr,
            paths,
            mut advertise_url,
            no_public_discovery,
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
            upgrade::health::guard(&dir.join("network.json"), true)?;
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

            let https_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), control_port);
            let bs_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bootstrap_port);
            if let Some(ip) = paths.advertise_ip {
                advertise_url.push(SocketAddr::new(ip, control_port).to_string());
            }
            let publication = Advertisement {
                listen: https_listen,
                manual: advertise_url,
                skip: tun_name.clone(),
                discover: !no_public_discovery,
            };
            let fast = dir.join("upgrade/pending.json").exists();
            let urls = if fast
                && let Ok(saved) = store.control_urls(&uuid_hex)
                && !saved.is_empty()
            {
                saved
            } else {
                publication.resolve().await?
            };
            let adv_bs_addr = SocketAddr::new(
                mesh_node::parse_control_addr(&urls[0])?.ip(),
                bootstrap_port,
            );

            let (srv_tls, spki) = store.build_controller_tls(&uuid_hex)?;
            let feed = BootstrapFeed::new(&store.build_bootstrap_manifest(
                &uuid_hex,
                urls.clone(),
                spki,
            )?)?;
            let iroh_secret = store.iroh_bootstrap_secret(&uuid_hex)?;

            // Start Iroh first-time bootstrap responder and embed its EndpointId into NetworkId
            let (net_id, _iroh_handle) = if fast {
                let feed = feed.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_live_iroh(iroh_secret, feed).await {
                        tracing::warn!(%e,"Iroh bootstrap unavailable")
                    }
                });
                (net_id, None)
            } else {
                match serve_live_iroh(iroh_secret, feed.clone()).await {
                    Ok((ep_id, h)) => {
                        let updated = store.update_bootstrap_endpoint(&uuid_hex, ep_id)?;
                        (updated, Some(h))
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Iroh bootstrap unavailable; falling back to manual --bootstrap");
                        (net_id, None)
                    }
                }
            };

            let (_ctrl_addr, ctrl_handle) =
                serve_control_rpc(https_listen, srv_tls, store.clone()).await?;
            let (_bs_addr, bs_handle) = serve_live_tcp(bs_listen, feed.clone()).await?;
            publication.maintain(store.clone(), uuid_hex.clone(), spki, feed, urls)?;
            upgrade::admin::schedule(store.clone(), uuid_hex.clone());

            // Save/update local state so `run_dynamic_daemon` connects directly to local controller
            let local_control_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), control_port);
            let mut st = NodeNetworkState::load(&state_path).unwrap_or(NodeNetworkState {
                local_path_overrides: Default::default(),
                exit_node: None,
                exit_bypass: Default::default(),
                network_id: net_id.encode(),
                control_addr: local_control_addr,
                control_alternatives: Vec::new(),
                bootstrap_addr: None,
                offline_manifest: false,
                control_cert_spki_sha256_hex: hex::encode(spki),
                virtual_ip: None,
                leaf_cert_der_hex: None,
                ca_cert_der_hex: None,
                cached_snapshot: None,
                max_revision: 0,
            });
            st.network_id = net_id.encode();
            st.control_addr = local_control_addr;
            st.control_alternatives.clear();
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

            let daemon_res = tokio::select! {
                res = run_dynamic_daemon(DynamicDaemonArgs {
                    exit: Default::default(),
                    identity_path: id_path,
                    state_path,
                    tun_name,
                    quic_port,
                    tcp_port,
                    admin_listen,
                    poll_secs: 5,
                    paths,
                    per_flow_fallback: false,
                    allow_relay: true,
                    skip_conflict_check: false,
                }) => res,
                ctrl = ctrl_handle => {
                    Err(anyhow::anyhow!("control RPC server exited unexpectedly: {ctrl:?}"))
                }
                bs = bs_handle => {
                    Err(anyhow::anyhow!("TCP bootstrap server exited unexpectedly: {bs:?}"))
                }
            };
            daemon_res?;
        }
        Commands::Exit { admin, action } => exit::run(admin, action).await?,
        Commands::Join {
            exit,
            network_id,
            bootstrap,
            nickname,
            tun_name,
            quic_port,
            tcp_port,
            admin_listen,
            paths,
            no_wait,
            data_dir,
        } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            std::fs::create_dir_all(&dir)?;
            let id_path = dir.join("identity.pem");
            let state_path = dir.join("network.json");

            upgrade::health::guard(&state_path, false)?;
            if !state_path
                .with_file_name("upgrade")
                .join("pending.json")
                .exists()
                && !state_path
                    .with_file_name("upgrade")
                    .join("rolled_back")
                    .exists()
            {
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
                    exit.apply(&state_path)?;
                    return Ok(());
                }

                // Automatically wait until the host approves this Node ID, then start TUN immediately!
                let state = NodeNetworkState::load(&state_path)?;
                let net_id = mesh_protocol::NetworkId::decode(&state.network_id)?;
                let uuid_hex = hex::encode(net_id.network_uuid);
                let client = state.control_client()?;

                println!(
                    "Waiting for host approval... (on host, run: mesh approve {})",
                    identity.node_id()
                );
                loop {
                    match client
                        .issue_or_renew_credentials(&uuid_hex, &identity)
                        .await
                    {
                        Ok((bundle, ip)) => {
                            let mut st = NodeNetworkState::load(&state_path)?;
                            st.remember_controller(&client);
                            st.virtual_ip = Some(ip);
                            st.leaf_cert_der_hex = Some(hex::encode(bundle.leaf_cert_der.as_ref()));
                            st.ca_cert_der_hex = Some(hex::encode(bundle.ca_cert_der.as_ref()));
                            st.save(&state_path)?;
                            println!("Approved! Assigned Virtual IP: {ip}. Starting TUN daemon...");
                            break;
                        }
                        Err(err) => {
                            if !matches!(err, mesh_control::ControlError::Unauthorized(_)) {
                                tracing::warn!(error = %err, "credential request failed; retrying");
                            }
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            run_dynamic_daemon(DynamicDaemonArgs {
                exit,
                identity_path: id_path,
                state_path,
                tun_name,
                quic_port,
                tcp_port,
                admin_listen,
                poll_secs: 5,
                paths,
                per_flow_fallback: false,
                allow_relay: true,
                skip_conflict_check: false,
            })
            .await?;
        }
        Commands::Pending { data_dir } => {
            let db = data_dir
                .map(|d| d.join("control.db"))
                .unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let reqs = store.list_join_requests(&uuid)?;
            println!(
                "{:<14} {:<10} {:<16} NODE_ID",
                "NODE_SHORT", "STATUS", "NICKNAME"
            );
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
            fixed_ips,
            data_dir,
        } => {
            let db = data_dir
                .map(|d| d.join("control.db"))
                .unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let fixed = (!fixed_ips.is_empty()).then_some(fixed_ips);
            let (ips, rev) =
                store.approve_member_with_ips(&uuid, &node_id, vec![MemberRole::Member], fixed)?;
            let joined = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            println!("Approved {node_id} -> [{joined}] (revision {rev})");
        }
        Commands::Revoke { node_id, data_dir } => {
            let db = data_dir
                .map(|d| d.join("control.db"))
                .unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let rev = store.revoke_member(&uuid, &node_id)?;
            println!("Revoked {node_id} (revision {rev})");
        }
        Commands::Restore {
            node_id,
            fixed_ips,
            data_dir,
        } => {
            let db = data_dir
                .map(|d| d.join("control.db"))
                .unwrap_or_else(default_db_path);
            let store = ControlStore::open(&db)?;
            let uuid = resolve_default_network_uuid(&store, None)?;
            let fixed = (!fixed_ips.is_empty()).then_some(fixed_ips);
            let (ips, rev) = store.restore_member(&uuid, &node_id, fixed)?;
            let joined = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            println!("Restored {node_id} -> [{joined}] (revision {rev})");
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
            NetworkCmd::Create {
                db,
                name,
                ipv4_pools,
                ipv6_rfc4193,
                ipv6_pools,
                mtu,
            } => {
                let db_path = db.unwrap_or_else(default_db_path);
                if let Some(parent) = db_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let store = ControlStore::open(&db_path)?;
                let cfg = mesh_protocol::IpAssignmentConfig::from_pool_cidrs(
                    ipv4_pools,
                    ipv6_pools,
                    ipv6_rfc4193,
                );
                let created = store.create_named_network(&name, cfg, mtu, [0u8; 32])?;
                println!("Network ID:   {}", created.network_id);
                println!("Network UUID: {}", created.network_uuid_hex);
                if !created.name.is_empty() {
                    println!("Name:         {}", created.name);
                }
                for pool in &created.ip_config.ipv4_pools {
                    println!("IPv4 pool:    {}", pool.cidr);
                }
                for pool in &created.ip_config.ipv6_pools {
                    println!("IPv6 pool:    {}", pool.cidr);
                }
                println!("IPv6 RFC4193: {}", created.ip_config.ipv6_rfc4193);
                println!("Inner MTU:    {}", created.inner_mtu);
                println!("Database:     {}", db_path.display());
            }
            NetworkCmd::SetMtu {
                db,
                network_uuid,
                mtu,
            } => {
                let db_path = db.unwrap_or_else(default_db_path);
                let store = ControlStore::open(&db_path)?;
                let uuid = resolve_unique_network_uuid(&store, network_uuid)?;
                let (old_mtu, rev) = store.update_network_mtu(&uuid, mtu)?;
                println!("Network UUID: {uuid}");
                if old_mtu == mtu {
                    println!("Inner MTU:    {mtu} (unchanged)");
                } else {
                    println!("Inner MTU:    {old_mtu} -> {mtu}");
                }
                println!("Revision:     {rev}");
            }
            NetworkCmd::Rename {
                db,
                network_uuid,
                name,
            } => {
                let db_path = db.unwrap_or_else(default_db_path);
                let store = ControlStore::open(&db_path)?;
                let uuid = resolve_unique_network_uuid(&store, network_uuid)?;
                let saved = store.update_network_name(&uuid, &name)?;
                println!("Network UUID: {uuid}");
                println!(
                    "Name:         {}",
                    if saved.is_empty() { "(cleared)" } else { &saved }
                );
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
                println!(
                    "{:<14} {:<10} {:<16} NODE_ID",
                    "NODE_SHORT", "STATUS", "NICKNAME"
                );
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
                fixed_ips,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let fixed = (!fixed_ips.is_empty()).then_some(fixed_ips);
                let (ips, rev) = store.approve_member_with_ips(
                    &uuid,
                    &node_id,
                    vec![MemberRole::Member],
                    fixed,
                )?;
                let joined = ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("Approved {node_id} -> [{joined}] (revision {rev})");
            }
            MemberCmd::SetIps {
                db,
                network_uuid,
                node_id,
                ips,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let rev = store.update_member(&uuid, &node_id, None, None, Some(ips))?;
                println!("Updated IPs for {node_id} (revision {rev})");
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
            MemberCmd::Restore {
                db,
                network_uuid,
                node_id,
                fixed_ips,
            } => {
                let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
                let uuid = resolve_default_network_uuid(&store, network_uuid)?;
                let fixed = (!fixed_ips.is_empty()).then_some(fixed_ips);
                let (ips, rev) = store.restore_member(&uuid, &node_id, fixed)?;
                let joined = ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("Restored {node_id} -> [{joined}] (revision {rev})");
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
                    println!(
                        "{:<12} {:<16} {:<8} NODE_ID",
                        "NICK", "VIRTUAL_IP", "PATHS"
                    );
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
        Commands::Ping(args) => ping::run(args).await?,
        Commands::Path { action } => match action {
            PathCmd::Policy {
                action,
                db,
                network_uuid,
            } => path_policy::apply(action, db, network_uuid)?,
            PathCmd::List { admin } => {
                let paths = path_policy::list(admin).await?;
                println!("{}", serde_json::to_string_pretty(&paths)?);
            }
            PathCmd::Set {
                target,
                path,
                admin,
            } => println!(
                "{}",
                post_admin_json(
                    admin,
                    "/admin/path-overrides",
                    &path_policy::LocalPath {
                        target,
                        relays: path.via
                    }
                )
                .await?
            ),
            PathCmd::Clear { target, admin } => {
                println!("{}", path_policy::clear(admin, &target).await?)
            }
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
                if let Ok(routes) = fetch_admin_json(admin, "/admin/topology").await {
                    if let Some(route) = routes
                        .as_array()
                        .and_then(|rs| rs.iter().find(|r| r["target"] == p["node_id"]))
                    {
                        println!("{}", serde_json::to_string_pretty(route)?);
                    } else {
                        println!("No route (available: false)");
                    }
                }
                let paths = p["paths"].as_array().cloned().unwrap_or_default();
                let total_tx: u64 = paths
                    .iter()
                    .map(|x| x["tx_bytes"].as_u64().unwrap_or(0))
                    .sum();
                println!(
                    "{:<4} {:<9} {:<4} {:<10} {:<22} {:<8} {:<8} {:<10} {:<10} SHARE",
                    "ID",
                    "PROTO",
                    "FAM",
                    "STATE",
                    "REMOTE",
                    "RTT_MS",
                    "MBPS",
                    "TX_BYTES",
                    "RX_BYTES"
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
            no_public_discovery,
        } => {
            let store = ControlStore::open(db.unwrap_or_else(default_db_path))?;
            let uuid = resolve_default_network_uuid(&store, network_uuid)?;
            let (srv_tls, spki) = store.build_controller_tls(&uuid)?;
            let publication = Advertisement {
                listen,
                manual: advertise_url,
                skip: "mesh0".into(),
                discover: !no_public_discovery,
            };
            let urls = publication.resolve().await?;
            let feed =
                BootstrapFeed::new(&store.build_bootstrap_manifest(&uuid, urls.clone(), spki)?)?;
            let iroh_secret = store.iroh_bootstrap_secret(&uuid)?;
            let iroh_handle = match serve_live_iroh(iroh_secret, feed.clone()).await {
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
            let (bs_addr, bs_handle) = serve_live_tcp(bootstrap_listen, feed.clone()).await?;
            publication.maintain(store.clone(), uuid.clone(), spki, feed, urls.clone())?;

            info!(
                %ctrl_addr,
                %bs_addr,
                advertise_urls = ?urls,
                spki_sha256 = %hex::encode(spki),
                "controller ready (binary CBOR over TLS 1.3 + X25519MLKEM768)"
            );
            upgrade::admin::schedule(store.clone(), uuid.clone());
            upgrade::shutdown().await?;
            ctrl_handle.abort();
            bs_handle.abort();
            if let Some(h) = iroh_handle {
                h.abort();
            }
        }
        Commands::Daemon { mode } => match mode {
            DaemonCmd::Run {
                exit,
                no_relay,
                identity,
                state,
                tun_name,
                quic_port,
                tcp_port,
                admin_listen,
                poll_secs,
                paths,
                per_flow_fallback,
                skip_conflict_check,
            } => {
                upgrade::health::guard(&state.clone().unwrap_or_else(default_state_path), false)?;
                run_dynamic_daemon(DynamicDaemonArgs {
                    exit: *exit,
                    allow_relay: !no_relay,
                    identity_path: identity.unwrap_or_else(default_identity_path),
                    state_path: state.unwrap_or_else(default_state_path),
                    tun_name,
                    quic_port,
                    tcp_port,
                    admin_listen,
                    poll_secs,
                    paths,
                    per_flow_fallback,
                    skip_conflict_check,
                })
                .await?;
            }
            DaemonCmd::Static { config } => {
                let raw = std::fs::read_to_string(&config)
                    .with_context(|| format!("read config {:?}", config))?;
                let cfg: StaticDaemonConfig = serde_json::from_str(&raw)?;
                tokio::spawn(run_static_daemon(cfg)).await??;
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
                quic_listen: SocketAddr::new(underlay_a.into(), 19433),
                tcp_listen: SocketAddr::new(underlay_a.into(), 19434),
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
                    quic_addr: Some(SocketAddr::new(underlay_b.into(), 19433)),
                    tcp_addr: Some(SocketAddr::new(underlay_b.into(), 19434)),
                    subnets: vec![],
                }],
            };
            let cfg_b = StaticDaemonConfig {
                tun_name: "mesh0".into(),
                virtual_ip: ip_b,
                prefix_len: 24,
                mtu: DEFAULT_INNER_MTU,
                quic_listen: SocketAddr::new(underlay_b.into(), 19433),
                tcp_listen: SocketAddr::new(underlay_b.into(), 19434),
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
                    quic_addr: Some(SocketAddr::new(underlay_a.into(), 19433)),
                    tcp_addr: Some(SocketAddr::new(underlay_a.into(), 19434)),
                    subnets: vec![],
                }],
            };

            let path_a = out_dir.join("node-a.json");
            let path_b = out_dir.join("node-b.json");
            write_restricted_file(&path_a, serde_json::to_string_pretty(&cfg_a)?.as_bytes())?;
            write_restricted_file(&path_b, serde_json::to_string_pretty(&cfg_b)?.as_bytes())?;
            println!("Generated static M0 pair in {}:", out_dir.display());
            println!(
                "  Node A ({}) -> {}",
                id_a.node_id().short_hex(),
                path_a.display()
            );
            println!(
                "  Node B ({}) -> {}",
                id_b.node_id().short_hex(),
                path_b.display()
            );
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
            println!(
                "TLS KEX groups: {:?} (hybrid PQ strictly enforced)",
                kx_names
            );
            println!("Default inner MTU: {} bytes", DEFAULT_INNER_MTU);
            let parsed: ipnet::Ipv4Net = cidr.parse()?;
            match check_local_route_conflict(parsed, None) {
                Ok(()) => {
                    println!("Route conflict check ({cidr}): OK (no overlap with local interfaces)")
                }
                Err(e) => println!("Route conflict check ({cidr}): CONFLICT -> {e}"),
            }
        }
    }
    Ok(())
}

pub(crate) async fn fetch_admin_json(admin: SocketAddr, path: &str) -> Result<serde_json::Value> {
    admin_json(admin, path, Method::GET, Vec::new()).await
}

async fn post_admin_json(
    admin: SocketAddr,
    path: &str,
    body: &impl serde::Serialize,
) -> Result<serde_json::Value> {
    admin_json(admin, path, Method::POST, serde_json::to_vec(body)?).await
}

async fn admin_json(
    admin: SocketAddr,
    path: &str,
    method: Method,
    payload: Vec<u8>,
) -> Result<serde_json::Value> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let stream = tokio::net::TcpStream::connect(admin)
            .await
            .with_context(|| format!("connect local daemon admin API at {admin}"))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1")
            .header("content-type", "application/json")
            .body(Full::new(bytes::Bytes::from(payload)))?;
        let resp = sender.send_request(req).await?;
        let status = resp.status();
        let body = resp.into_body().collect().await?.to_bytes();
        if !status.is_success() {
            anyhow::bail!("{}", String::from_utf8_lossy(&body))
        }
        Ok(serde_json::from_slice(&body)?)
    })
    .await
    .map_err(|_| anyhow::anyhow!("local daemon admin API request timed out ({admin}{path})"))?
}

fn write_restricted_file(path: &PathBuf, data: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
