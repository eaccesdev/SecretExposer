use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::db::models::SecretRow;
use crate::github::auth::PatPool;
use crate::github::client::GitHubClient;
use crate::github::issue;

/// Create a responsible disclosure GitHub Issue for a discovered secret.
pub async fn notify_via_github_issue(
    pool: &SqlitePool,
    config: &AppConfig,
    secret: &SecretRow,
) -> Result<bool> {
    // Check if already notified via GitHub
    if crate::db::queries::has_been_notified(pool, secret.id, "github_issue").await? {
        tracing::debug!("Already notified secret {} via GitHub issue", secret.id);
        return Ok(false);
    }

    let owner_repo = match &secret.source_repo {
        Some(r) => r.clone(),
        None => return Ok(false),
    };

    let file_path = secret.source_file.clone().unwrap_or_else(|| "unknown".into());
    let line_number = secret.source_line.map(|l| l as usize);

    // Create a redacted value for display
    let redacted = if let Some(ref val) = secret.secret_value {
        redact(val)
    } else {
        format!("{}...", &secret.secret_hash[..12])
    };

    let pat_pool = PatPool::new(config.github.pats.clone());
    let client = GitHubClient::new(pat_pool, config.proxy.url.as_deref())?;

    match issue::create_disclosure_issue(
        &client,
        &owner_repo,
        &secret.secret_type,
        &file_path,
        line_number,
        &redacted,
    )
    .await
    {
        Ok(issue_url) => {
            println!(
                "    {} [GH] Issue created: {}",
                style("✓").green(),
                style(&issue_url).underlined(),
            );

            crate::db::queries::insert_notification(
                pool,
                secret.id,
                "github_issue",
                &issue_url,
                true,
                "",
                "",
            )
            .await?;

            Ok(true)
        }
        Err(e) => {
            println!(
                "    {} [GH] Failed to create issue on {}: {}",
                style("✗").red(),
                owner_repo,
                e,
            );

            crate::db::queries::insert_notification(
                pool,
                secret.id,
                "github_issue",
                &owner_repo,
                false,
                &e.to_string(),
                "",
            )
            .await?;

            Ok(false)
        }
    }
}

/// Redact a secret value for display: first 8 chars + "..." + last 4 chars
fn redact(value: &str) -> String {
    if value.len() <= 16 {
        return format!("{}...", &value[..value.len().min(8)]);
    }
    format!("{}...{}", &value[..8], &value[value.len() - 4..])
}
