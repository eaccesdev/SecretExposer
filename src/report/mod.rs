pub mod html;
pub mod json;

use anyhow::Result;
use sqlx::SqlitePool;

use crate::cli::ReportArgs;

/// Run the report subcommand.
pub async fn run_report(pool: &SqlitePool, args: ReportArgs) -> Result<()> {
    match args.format {
        crate::cli::ReportFormat::Json => json::generate(pool, &args).await,
        crate::cli::ReportFormat::Html => html::generate(pool, &args).await,
    }
}
