use std::path::PathBuf;

use anyhow::{Context, Result};
use file_rotate::{ContentLimit, FileRotate, compression::Compression, suffix::AppendCount};
use tracing::Level;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

pub struct LoggingConfig {
    pub verbose: bool,
    pub file_log_path: Option<PathBuf>,
}

pub fn init(config: &LoggingConfig) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>> {
    let level = if config.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };
    let env_filter = EnvFilter::new(format!("mesh={}", level));
    let stdout_layer = fmt::layer().with_target(false).compact();

    if let Some(path) = &config.file_log_path {
        let file_appender = FileRotate::new(
            path.clone(),
            AppendCount::new(3),
            ContentLimit::Bytes(10 * 1024 * 1024),
            Compression::OnRotate(1),
            None,
        );
        let (file_writer, file_guard) = tracing_appender::non_blocking(file_appender);
        let file_layer = fmt::layer()
            .with_target(false)
            .compact()
            .with_ansi(false)
            .with_writer(file_writer);

        tracing_subscriber::registry()
            .with(env_filter)
            .with(stdout_layer)
            .with(file_layer)
            .try_init()
            .context("failed to initialize tracing subscriber")?;
            
        Ok(Some(file_guard))
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(stdout_layer)
            .try_init()
            .context("failed to initialize tracing subscriber")?;
            
        Ok(None)
    }
}
