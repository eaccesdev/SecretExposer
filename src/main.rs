mod cli;
mod config;
mod db;
mod distributed;
mod github;
mod monitor;
mod notifier;
mod report;
mod scanner;
mod telegram;
mod tui;
mod validator;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use cli::{Cli, Command};
use config::AppConfig;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // ── Logging ──
    let env_filter = if cli.verbose {
        EnvFilter::new("debug")
    } else if cli.quiet {
        EnvFilter::new("error")
    } else {
        EnvFilter::new("info")
    };

    let file_appender =
        tracing_appender::rolling::RollingFileAppender::builder()
            .rotation(tracing_appender::rolling::Rotation::NEVER)
            .filename_prefix("secret-exposer")
            .filename_suffix("log")
            .max_log_files(3)
            .build(".")
            .expect("failed to create log appender");

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer().with_target(false).with_ansi(true))
        .with(
            fmt::layer()
                .with_target(true)
                .with_ansi(false)
                .with_writer(file_appender),
        )
        .init();

    // ── Config ──
    let config = AppConfig::load(cli.config.as_deref())?;

    // ── Database ──
    let db_path = cli
        .db
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("secret-exposer.db"));
    let pool = db::init(db_path).await?;

    // ── Banner ──
    tui::print_banner();

    // ── Dispatch ──
    match cli.command {
        Command::Scan(args) => {
            scanner::run_scan(&pool, &config, args).await?;
        }
        Command::Expose(args) => {
            telegram::disclosure::run_expose(&pool, &config, args).await?;
        }
        Command::Report(args) => {
            report::run_report(&pool, args).await?;
        }
        Command::Tokens(args) => {
            db::tokens_cmd::run_tokens(&pool, args).await?;
        }
    }

    Ok(())
}
