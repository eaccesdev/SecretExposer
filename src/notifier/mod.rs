pub mod github_issue;
pub mod telegram;

use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::config::AppConfig;

/// Notify owners of all un-notified active secrets.
pub async fn notify_new_secrets(pool: &SqlitePool, config: &AppConfig) -> Result<()> {
    let secrets = crate::db::queries::get_unnotified_secrets(pool).await?;

    if secrets.is_empty() {
        println!("  {} No new secrets to notify about.", style("ℹ").dim());
        return Ok(());
    }

    println!(
        "  {} Notifying about {} new secret(s)…",
        style("→").cyan(),
        style(secrets.len()).bold(),
    );

    for secret in &secrets {
        let mut notified = false;

        // Telegram notification (for telegram tokens only)
        if secret.secret_type == "telegram" {
            if let Some(ref token_value) = secret.secret_value {
                match telegram::notify_via_telegram(pool, secret, token_value).await {
                    Ok(true) => notified = true,
                    Ok(false) => {}
                    Err(e) => tracing::warn!("Telegram notification failed: {e}"),
                }
            }
        }

        // GitHub Issue notification (for all types found on GitHub)
        if secret.source_repo.is_some() && !config.github.pats.is_empty() {
            match github_issue::notify_via_github_issue(pool, config, secret).await {
                Ok(true) => notified = true,
                Ok(false) => {}
                Err(e) => tracing::warn!("GitHub issue notification failed: {e}"),
            }
        }

        if notified {
            crate::db::queries::update_secret_status(pool, secret.id, "notified").await?;
        }
    }

    Ok(())
}
