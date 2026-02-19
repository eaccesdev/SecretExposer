pub mod models;
pub mod queries;
pub mod tokens_cmd;

use std::path::Path;

use anyhow::Result;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

/// Initialize the SQLite database: create file, run migrations, return pool.
pub async fn init(path: &Path) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    // Run migrations
    let migration_001 = include_str!("../../migrations/001_initial.sql");
    sqlx::raw_sql(migration_001).execute(&pool).await?;

    let migration_002 = include_str!("../../migrations/002_distributed_correlation.sql");
    sqlx::raw_sql(migration_002).execute(&pool).await?;

    tracing::info!("Database initialized at {}", path.display());
    Ok(pool)
}
