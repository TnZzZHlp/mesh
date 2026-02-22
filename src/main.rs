use anyhow::Result;
use clap::Parser;

use mesh::app::{Args, run};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_thread_ids(true)
        .compact()
        .init();

    run(Args::parse()).await
}
