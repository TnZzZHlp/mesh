use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use mesh::{Config, KeyPair};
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

fn run(config_path: PathBuf, log_level: String) -> Result<()> {
    init_logging(&log_level)?;
    let _config = Config::from_file(&config_path)?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config, log_level } => run(config, log_level)?,
        Commands::Keygen => run_keygen()?,
    }
    Ok(())
}
