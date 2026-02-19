use anyhow::Result;
use sqlx::SqlitePool;

use super::models::{ChatRow, NotificationRow, ScanStateRow, SecretRow};

// ─── Secrets ─────────────────────────────────────────────────

/// Insert a secret if it doesn't exist (by hash). Returns the row id.
pub async fn upsert_secret(
    pool: &SqlitePool,
    secret_type: &str,
    secret_hash: &str,
    secret_value: Option<&str>,
    source_url: Option<&str>,
    source_repo: Option<&str>,
    source_file: Option<&str>,
    source_line: Option<i64>,
    source_context: Option<&str>,
) -> Result<i64> {
    let result = sqlx::query_scalar::<_, i64>(
        r#"
        INSERT INTO secrets (secret_type, secret_hash, secret_value,
                             source_url, source_repo, source_file, source_line, source_context)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ON CONFLICT(secret_hash) DO UPDATE SET
            last_seen_at = datetime('now'),
            source_url = COALESCE(?4, secrets.source_url),
            source_repo = COALESCE(?5, secrets.source_repo)
        RETURNING id
        "#,
    )
    .bind(secret_type)
    .bind(secret_hash)
    .bind(secret_value)
    .bind(source_url)
    .bind(source_repo)
    .bind(source_file)
    .bind(source_line)
    .bind(source_context)
    .fetch_one(pool)
    .await?;

    Ok(result)
}

/// Check if a secret already exists by hash.
pub async fn secret_exists(pool: &SqlitePool, secret_hash: &str) -> Result<bool> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM secrets WHERE secret_hash = ?1",
    )
    .bind(secret_hash)
    .fetch_one(pool)
    .await?;

    Ok(count > 0)
}

/// Get all secrets that haven't been notified yet.
pub async fn get_unnotified_secrets(pool: &SqlitePool) -> Result<Vec<SecretRow>> {
    let rows = sqlx::query_as::<_, SecretRow>(
        "SELECT * FROM secrets WHERE status = 'active' ORDER BY first_seen_at DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Get all secrets, optionally filtered by type and/or status.
pub async fn get_secrets(
    pool: &SqlitePool,
    secret_type: Option<&str>,
    status: Option<&str>,
) -> Result<Vec<SecretRow>> {
    let mut query = String::from("SELECT * FROM secrets WHERE 1=1");
    if secret_type.is_some() {
        query.push_str(" AND secret_type = ?1");
    }
    if status.is_some() {
        query.push_str(" AND status = ?2");
    }
    query.push_str(" ORDER BY first_seen_at DESC");

    // Build query dynamically
    let rows = sqlx::query_as::<_, SecretRow>(&query)
        .bind(secret_type.unwrap_or(""))
        .bind(status.unwrap_or(""))
        .fetch_all(pool)
        .await?;

    Ok(rows)
}

/// Get secrets filtered for listing (proper dynamic query).
pub async fn list_secrets(
    pool: &SqlitePool,
    secret_type: Option<&str>,
    status: Option<&str>,
) -> Result<Vec<SecretRow>> {
    // Use a simpler approach — fetch all and filter in memory for small datasets.
    // For large datasets, we'd generate the SQL properly.
    let all = sqlx::query_as::<_, SecretRow>(
        "SELECT * FROM secrets ORDER BY first_seen_at DESC",
    )
    .fetch_all(pool)
    .await?;

    let filtered: Vec<SecretRow> = all
        .into_iter()
        .filter(|s| {
            secret_type
                .map(|t| s.secret_type == t)
                .unwrap_or(true)
        })
        .filter(|s| {
            status
                .map(|st| s.status == st)
                .unwrap_or(true)
        })
        .collect();

    Ok(filtered)
}

/// Update a secret's status.
pub async fn update_secret_status(
    pool: &SqlitePool,
    secret_id: i64,
    status: &str,
) -> Result<()> {
    sqlx::query("UPDATE secrets SET status = ?1 WHERE id = ?2")
        .bind(status)
        .bind(secret_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete secrets by status (e.g., prune revoked).
pub async fn delete_secrets_by_status(pool: &SqlitePool, status: &str) -> Result<u64> {
    let result = sqlx::query("DELETE FROM secrets WHERE status = ?1")
        .bind(status)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Get telegram-type secrets that have a stored value (for expose command).
pub async fn get_telegram_tokens(pool: &SqlitePool) -> Result<Vec<SecretRow>> {
    let rows = sqlx::query_as::<_, SecretRow>(
        "SELECT * FROM secrets WHERE secret_type = 'telegram' AND secret_value IS NOT NULL ORDER BY first_seen_at DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

// ─── Chats ───────────────────────────────────────────────────

/// Insert a discovered chat.
pub async fn upsert_chat(
    pool: &SqlitePool,
    secret_id: i64,
    chat_id: i64,
    title: &str,
    chat_type: &str,
    username: &str,
    member_count: i64,
    description: &str,
) -> Result<i64> {
    let result = sqlx::query_scalar::<_, i64>(
        r#"
        INSERT INTO chats (secret_id, chat_id, title, chat_type, username, member_count, description)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(secret_id, chat_id) DO UPDATE SET
            title = ?3,
            chat_type = ?4,
            member_count = ?6
        RETURNING id
        "#,
    )
    .bind(secret_id)
    .bind(chat_id)
    .bind(title)
    .bind(chat_type)
    .bind(username)
    .bind(member_count)
    .bind(description)
    .fetch_one(pool)
    .await?;

    Ok(result)
}

/// Get chats for a secret.
pub async fn get_chats_for_secret(pool: &SqlitePool, secret_id: i64) -> Result<Vec<ChatRow>> {
    let rows = sqlx::query_as::<_, ChatRow>(
        "SELECT * FROM chats WHERE secret_id = ?1",
    )
    .bind(secret_id)
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

// ─── Notifications ───────────────────────────────────────────

/// Record a notification.
pub async fn insert_notification(
    pool: &SqlitePool,
    secret_id: i64,
    channel: &str,
    target: &str,
    success: bool,
    error: &str,
    message_id: &str,
) -> Result<i64> {
    let result = sqlx::query_scalar::<_, i64>(
        r#"
        INSERT INTO notifications (secret_id, channel, target, success, error, message_id)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        RETURNING id
        "#,
    )
    .bind(secret_id)
    .bind(channel)
    .bind(target)
    .bind(success as i64)
    .bind(error)
    .bind(message_id)
    .fetch_one(pool)
    .await?;

    Ok(result)
}

/// Get notifications for a secret.
pub async fn get_notifications_for_secret(
    pool: &SqlitePool,
    secret_id: i64,
) -> Result<Vec<NotificationRow>> {
    let rows = sqlx::query_as::<_, NotificationRow>(
        "SELECT * FROM notifications WHERE secret_id = ?1 ORDER BY sent_at DESC",
    )
    .bind(secret_id)
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Check if any successful notification has been sent for a secret on a specific channel.
pub async fn has_been_notified(
    pool: &SqlitePool,
    secret_id: i64,
    channel: &str,
) -> Result<bool> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM notifications WHERE secret_id = ?1 AND channel = ?2 AND success = 1",
    )
    .bind(secret_id)
    .bind(channel)
    .fetch_one(pool)
    .await?;

    Ok(count > 0)
}

/// Get all notifications (for reports).
pub async fn get_all_notifications(pool: &SqlitePool) -> Result<Vec<NotificationRow>> {
    let rows = sqlx::query_as::<_, NotificationRow>(
        "SELECT * FROM notifications ORDER BY sent_at DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

// ─── Scan State ──────────────────────────────────────────────

/// Get scan state for a query.
pub async fn get_scan_state(pool: &SqlitePool, query: &str) -> Result<Option<ScanStateRow>> {
    let row = sqlx::query_as::<_, ScanStateRow>(
        "SELECT * FROM scan_state WHERE query = ?1",
    )
    .bind(query)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Update scan state for a query.
pub async fn upsert_scan_state(
    pool: &SqlitePool,
    query: &str,
    last_page: i64,
    last_result_indexed_at: Option<&str>,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO scan_state (query, last_page, last_result_indexed_at, last_run_at)
        VALUES (?1, ?2, ?3, datetime('now'))
        ON CONFLICT(query) DO UPDATE SET
            last_page = ?2,
            last_result_indexed_at = COALESCE(?3, scan_state.last_result_indexed_at),
            last_run_at = datetime('now')
        "#,
    )
    .bind(query)
    .bind(last_page)
    .bind(last_result_indexed_at)
    .execute(pool)
    .await?;

    Ok(())
}
