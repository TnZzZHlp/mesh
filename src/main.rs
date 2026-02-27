use anyhow::Result;
use clap::Parser;
use tracing::Level;

use mesh::app::{Args, run};

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let level = if args.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };

    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_thread_ids(true)
        .compact()
        .init();

    run(args).await
}
