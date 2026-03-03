use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh P2P Network")]
pub struct Cli {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    Daemon(DaemonArgs),
    Peers(PeersArgs),
    ReportEndpoint(ReportEndpointArgs),
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[arg(long, default_value = "mesh0")]
    pub name: String,

    #[arg(long, default_value = "10.10.0.1")]
    pub ipv4: Ipv4Addr,

    #[arg(long, default_value = "255.255.255.0")]
    pub netmask: Ipv4Addr,

    #[arg(long)]
    pub ipv6: Option<Ipv6Addr>,

    #[arg(long, default_value_t = 64)]
    pub ipv6_prefix_len: u8,

    #[arg(long, default_value_t = 1280)]
    pub mtu: i32,

    #[arg(long, default_value = "0.0.0.0:0")]
    pub bind: SocketAddr,

    #[arg(long, value_delimiter = ',')]
    pub peers: Vec<SocketAddr>,

    #[arg(long)]
    pub advertise_addr: Option<SocketAddr>,

    #[arg(long)]
    pub advertise_routes: Option<String>,

    #[arg(long)]
    pub hostname: Option<String>,

    #[arg(short = 'v')]
    pub verbose: bool,

    #[arg(long, default_value_t = false)]
    pub enable_file_log: bool,

    #[arg(long)]
    pub log_file_path: Option<PathBuf>,

    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket_path: PathBuf,
}

#[derive(Debug, Args)]
pub struct PeersArgs {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,

    #[arg(short = 'v')]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct ReportEndpointArgs {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,
}

pub fn get_hostname() -> Option<String> {
    hostname::get().ok().and_then(|h| h.into_string().ok())
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Command::Daemon(args)) => crate::app::run_daemon(args).await,
        Some(Command::Peers(args)) => run_peers(args).await,
        Some(Command::ReportEndpoint(args)) => run_report_endpoint(args).await,
        None => anyhow::bail!("no command provided; try 'mesh daemon' or 'mesh peers'"),
    }
}

async fn run_peers(args: PeersArgs) -> Result<()> {
    let peers = crate::control::socket::list_peers_client(&args.socket).await?;
    crate::control::socket::print_peers_table(&peers, args.verbose);
    Ok(())
}

async fn run_report_endpoint(args: ReportEndpointArgs) -> Result<()> {
    let report = crate::control::socket::report_endpoint_client(&args.socket).await?;
    crate::control::socket::print_endpoint_report_table(&report);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn daemon_args_peers_parses_comma_separated_with_bracketed_ipv6() {
        let cli = Cli::try_parse_from([
            "mesh",
            "daemon",
            "--peers",
            "159.75.182.249:30003,[2402:4e00:1013:e500::1]:30003",
        ])
        .unwrap();

        let Some(Command::Daemon(args)) = cli.command else {
            panic!("expected daemon command");
        };

        assert_eq!(args.peers.len(), 2);
        assert_eq!(
            args.peers[0],
            "159.75.182.249:30003".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            args.peers[1],
            "[2402:4e00:1013:e500::1]:30003"
                .parse::<SocketAddr>()
                .unwrap()
        );
    }
}
