use serde::Serialize;

/// A discovered secret stored in the database.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SecretRow {
    pub id: i64,
    pub secret_type: String,
    pub secret_hash: String,
    pub secret_value: Option<String>,
    pub source_url: Option<String>,
    pub source_repo: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<i64>,
    pub source_context: Option<String>,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub status: String,
}

/// A chat associated with a bot token.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ChatRow {
    pub id: i64,
    pub secret_id: i64,
    pub chat_id: i64,
    pub title: String,
    pub chat_type: String,
    pub username: String,
    pub member_count: i64,
    pub description: String,
    pub discovered_at: String,
}

/// A notification sent about a discovered secret.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NotificationRow {
    pub id: i64,
    pub secret_id: i64,
    pub channel: String,
    pub target: String,
    pub sent_at: String,
    pub success: i64,
    pub error: String,
    pub message_id: String,
}

/// Tracks pagination state for a GitHub search query.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ScanStateRow {
    pub id: i64,
    pub query: String,
    pub last_page: i64,
    pub last_result_indexed_at: Option<String>,
    pub last_run_at: String,
}
