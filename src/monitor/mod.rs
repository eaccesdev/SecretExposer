pub mod telegram;

use anyhow::Result;
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::scanner::types::FoundSecret;

/// Send monitoring alerts for newly discovered secrets.
/// Called after each scan round if monitoring is configured.
pub async fn report_findings(
    pool: &SqlitePool,
    config: &AppConfig,
    secrets: &[FoundSecret],
    new_count: usize,
    scan_source: &str,
) -> Result<()> {
    if !config.monitoring.is_active() {
        return Ok(());
    }

    if secrets.is_empty() {
        return Ok(());
    }

    telegram::send_scan_report(pool, config, secrets, new_count, scan_source).await?;

    Ok(())
}
