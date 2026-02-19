pub mod correlation;
pub mod entropy;
pub mod github;
pub mod local;
pub mod patterns;
pub mod query_builder;
pub mod types;

use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::cli::ScanArgs;
use crate::config::AppConfig;

use self::types::FoundSecret;

/// Main entry point for the `scan` subcommand.
pub async fn run_scan(pool: &SqlitePool, config: &AppConfig, args: ScanArgs) -> Result<()> {
    let interval = crate::tui::parse_interval(&args.interval);

    loop {
        println!(
            "\n{}",
            style("── Scan Round ──").cyan().bold()
        );

        let secrets: Vec<FoundSecret> = match args.source {
            crate::cli::ScanSource::Github => {
                github::scan_github(pool, config, &args).await?
            }
            crate::cli::ScanSource::Local => {
                let path = args.path.as_deref()
                    .ok_or_else(|| anyhow::anyhow!("--path required for local scans"))?;
                local::scan_directory(path, &args).await?
            }
            crate::cli::ScanSource::All => {
                let mut all = Vec::new();

                // GitHub scan
                let gh = github::scan_github(pool, config, &args).await?;
                all.extend(gh);

                // Local scan (optional)
                if let Some(ref path) = args.path {
                    let loc = local::scan_directory(path, &args).await?;
                    all.extend(loc);
                }

                all
            }
        };

        // Store and optionally notify
        let new_count = store_secrets(pool, &secrets).await?;

        println!(
            "\n{} Found {} secret(s), {} new",
            style("✓").green(),
            style(secrets.len()).bold(),
            style(new_count).green().bold(),
        );

        // ── Correlation tracking ──
        if !secrets.is_empty() {
            match correlation::track_batch(pool, &secrets).await {
                Ok(tracked) => {
                    tracing::info!("Tracked {} occurrence(s) for correlation", tracked);
                }
                Err(e) => {
                    tracing::warn!("Correlation tracking failed: {}", e);
                }
            }
        }

        // ── Live Validation Pipeline ──
        if !secrets.is_empty() && !args.dry_run {
            println!("{}", style("── Validating Secrets ──").cyan().bold());
            match crate::validator::validate_secrets(pool, config, &secrets).await {
                Ok(live) => {
                    println!(
                        "{} Validated: {} live, {} dead/revoked",
                        style("✓").green(),
                        style(live).red().bold(),
                        style(secrets.len() - live).dim(),
                    );
                }
                Err(e) => {
                    tracing::warn!("Validation pipeline failed: {}", e);
                }
            }
        }

        // ── Monitoring: send rich report to private Telegram group ──
        let source_label = match args.source {
            crate::cli::ScanSource::Github => "GitHub Code Search",
            crate::cli::ScanSource::Local => args.path.as_deref().map(|p| p.to_str().unwrap_or("local")).unwrap_or("local"),
            crate::cli::ScanSource::All => "GitHub + Local",
        };
        if let Err(e) = crate::monitor::report_findings(pool, config, &secrets, new_count, source_label).await {
            tracing::warn!("Monitoring report failed: {}", e);
        }

        if !args.dry_run && args.auto_notify && new_count > 0 {
            println!(
                "{}",
                style("Auto-notification enabled — notifying owners...").yellow()
            );
            crate::notifier::notify_new_secrets(pool, config).await?;
        }

        if !args.continuous {
            break;
        }

        println!(
            "{}",
            style(format!("Next scan in {}s (Ctrl+C to stop)...", interval)).dim()
        );
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
    }

    Ok(())
}

/// Store discovered secrets in the database, returning how many are newly inserted.
/// Note: For GitHub scans, secrets are already stored incrementally in scan_github.
/// This handles local scans and any that weren't stored yet (dedup via upsert).
async fn store_secrets(pool: &SqlitePool, secrets: &[FoundSecret]) -> Result<usize> {
    let mut new_count = 0;

    for secret in secrets {
        let hash = patterns::hash_secret(&secret.value);
        let existed = crate::db::queries::secret_exists(pool, &hash).await?;

        // Store value for all validatable types, not just Telegram
        let store_value = if github::is_validatable(&secret.secret_type) {
            Some(secret.value.as_str())
        } else {
            None
        };

        crate::db::queries::upsert_secret(
            pool,
            &secret.secret_type.as_str(),
            &hash,
            store_value,
            secret.source_url.as_deref(),
            secret.source_repo.as_deref(),
            secret.source_file.as_deref(),
            secret.source_line.map(|l| l as i64),
            secret.context.as_deref(),
        )
        .await?;

        if !existed {
            new_count += 1;
        }
    }

    Ok(new_count)
}
