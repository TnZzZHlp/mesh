use anyhow::Result;
use clap::Parser;

use mesh::cli::{Cli, Command, run};
use mesh::logging::{self, LoggingConfig};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = extract_logging_config(&cli);
    let _guard = logging::init(&config)?;
    run(cli).await
}

fn extract_logging_config(cli: &Cli) -> LoggingConfig {
    let verbose = match &cli.command {
        Some(Command::Daemon(args)) => args.verbose,
        _ => false,
    };

    let file_log_path = match &cli.command {
        Some(Command::Daemon(args)) if args.enable_file_log => args.log_file_path.clone(),
        _ => None,
    };

    LoggingConfig {
        verbose,
        file_log_path,
    }
}
