use anyhow::Result;
use clap::Parser;
use tracing::Level;

use mesh::app::{Cli, run};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let verbose = match &cli.command {
        Some(mesh::app::Command::Daemon(args)) => args.verbose,
        Some(mesh::app::Command::Peers(_)) => false,
        Some(mesh::app::Command::ReportEndpoint(_)) => false,
        None => false,
    };
    let level = if verbose { Level::DEBUG } else { Level::INFO };

    let env_filter = tracing_subscriber::EnvFilter::new(format!("mesh={}", level));

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .compact()
        .init();

    run(cli).await
}
