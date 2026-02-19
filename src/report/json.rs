use anyhow::Result;
use console::style;
use serde::Serialize;
use sqlx::SqlitePool;

use crate::cli::ReportArgs;
use crate::db::queries;

#[derive(Serialize)]
struct JsonReport {
    generated_at: String,
    summary: Summary,
    secrets: Vec<SecretEntry>,
    notifications: Vec<NotificationEntry>,
}

#[derive(Serialize)]
struct Summary {
    total_secrets: usize,
    active: usize,
    notified: usize,
    revoked: usize,
    total_notifications: usize,
    successful_notifications: usize,
}

#[derive(Serialize)]
struct SecretEntry {
    id: i64,
    secret_type: String,
    hash_prefix: String,
    source_repo: Option<String>,
    source_file: Option<String>,
    status: String,
    first_seen: String,
}

#[derive(Serialize)]
struct NotificationEntry {
    secret_id: i64,
    channel: String,
    target: String,
    sent_at: String,
    success: bool,
}

pub async fn generate(pool: &SqlitePool, args: &ReportArgs) -> Result<()> {
    let secrets = queries::list_secrets(pool, None, None).await?;
    let notifications = queries::get_all_notifications(pool).await?;

    let active = secrets.iter().filter(|s| s.status == "active").count();
    let notified = secrets.iter().filter(|s| s.status == "notified").count();
    let revoked = secrets.iter().filter(|s| s.status == "revoked").count();
    let successful_notifs = notifications.iter().filter(|n| n.success > 0).count();

    let report = JsonReport {
        generated_at: chrono::Utc::now().to_rfc3339(),
        summary: Summary {
            total_secrets: secrets.len(),
            active,
            notified,
            revoked,
            total_notifications: notifications.len(),
            successful_notifications: successful_notifs,
        },
        secrets: secrets
            .iter()
            .map(|s| SecretEntry {
                id: s.id,
                secret_type: s.secret_type.clone(),
                hash_prefix: s.secret_hash.chars().take(12).collect(),
                source_repo: s.source_repo.clone(),
                source_file: s.source_file.clone(),
                status: s.status.clone(),
                first_seen: s.first_seen_at.clone(),
            })
            .collect(),
        notifications: notifications
            .iter()
            .map(|n| NotificationEntry {
                secret_id: n.secret_id,
                channel: n.channel.clone(),
                target: n.target.clone(),
                sent_at: n.sent_at.clone(),
                success: n.success > 0,
            })
            .collect(),
    };

    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(&args.output, &json)?;

    println!(
        "{} JSON report written to {}",
        style("✓").green(),
        style(args.output.display()).cyan(),
    );

    Ok(())
}
