use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use mesh::ipc::{
    IpcRequest, PeersResponse, connect, format_duration_ago, read_json_line, write_json_line,
};
use mesh::{App, Config, KeyPair};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "mesh")]
#[command(about = "Mesh VPN - A secure peer-to-peer VPN")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Run {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(short, long, default_value = "info")]
        log_level: String,
    },
    Peers {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    Keygen,
}

fn init_logging(level: &str) -> Result<()> {
    let filter = EnvFilter::try_new(level).or_else(|_| EnvFilter::try_new("info"))?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    Ok(())
}

fn run_keygen() -> Result<()> {
    let keypair = KeyPair::generate();
    let (private_key, public_key) = keypair.to_base64();
    println!("private_key: {}", private_key);
    println!("public_key: {}", public_key);
    Ok(())
}

async fn run_peers(config: Option<PathBuf>, socket: Option<PathBuf>) -> Result<()> {
    let socket_path = match socket {
        Some(path) => path,
        None => match config {
            Some(config_path) => Config::from_file(&config_path)
                .with_context(|| {
                    format!(
                        "failed to read config for peers command: {}",
                        config_path.display()
                    )
                })?
                .interface
                .ipc_socket_path
                .into(),
            None => PathBuf::from("/tmp/mesh.sock"),
        },
    };

    let mut stream = connect(&socket_path).await?;
    write_json_line(&mut stream, &IpcRequest::GetPeers).await?;
    let response: PeersResponse = read_json_line(&mut stream).await?;

    print_peers_response(&response);
    Ok(())
}

fn print_peers_response(response: &PeersResponse) {
    println!("interface: {}", response.interface.name);
    println!("  public key: {}", response.interface.public_key);
    println!("  private key: (hidden)");
    println!("  listening port: {}", response.interface.listen_port);

    for peer in &response.peers {
        println!();
        println!("peer: {}", peer.public_key);

        if !peer.endpoints.is_empty() {
            let endpoints = peer
                .endpoints
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            println!("  endpoints: {}", endpoints);
        }

        if !peer.allowed_ips.is_empty() {
            println!("  allowed ips: {}", peer.allowed_ips.join(", "));
        }

        if let Some(age_secs) = peer.latest_handshake_age_secs {
            println!(
                "  latest handshake: {}",
                format_duration_ago(Duration::from_secs(age_secs))
            );
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config, log_level } => {
            init_logging(&log_level)?;
            let cfg = Config::from_file(&config)?;
            let app = App::new(cfg)?;
            app.run().await?;
        }
        Commands::Peers { config, socket } => run_peers(config, socket).await?,
        Commands::Keygen => run_keygen()?,
    }
    Ok(())
}
