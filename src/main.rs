use anyhow::Result;
use clap::Parser;
use tracing::Level;

use mesh::app::{Cli, run};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let verbose = match &cli.command {
        mesh::app::Command::Daemon(args) => args.verbose,
        mesh::app::Command::Peers(_) => false,
        mesh::app::Command::ReportEndpoint(_) => false,
    };
    let level = if verbose { Level::DEBUG } else { Level::INFO };

    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .compact()
        .init();

    run(cli).await
}
