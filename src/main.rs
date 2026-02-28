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
        Some(mesh::app::Command::ShowLinkState(_)) => false,
        None => false,
    };
    let level = if verbose { Level::DEBUG } else { Level::INFO };

    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .compact()
        .init();

    run(cli).await
}
