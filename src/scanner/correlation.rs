use anyhow::Result;
use sqlx::SqlitePool;

use crate::scanner::patterns::hash_secret;
use crate::scanner::types::{FoundSecret, SecretType};

/// Track a secret occurrence across repositories for correlation.
pub async fn track_occurrence(
    pool: &SqlitePool,
    secret: &FoundSecret,
    author: Option<&str>,
) -> Result<()> {
    let hash = hash_secret(&secret.value);

    sqlx::query(
        r#"
        INSERT INTO secret_occurrences (secret_hash, source_repo, source_file, source_url, author)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(secret_hash, source_repo, source_file) DO UPDATE SET
            last_seen_at = datetime('now'),
            source_url = COALESCE(?4, secret_occurrences.source_url)
        "#,
    )
    .bind(&hash)
    .bind(secret.source_repo.as_deref().unwrap_or("unknown"))
    .bind(secret.source_file.as_deref().unwrap_or("unknown"))
    .bind(secret.source_url.as_deref())
    .bind(author)
    .execute(pool)
    .await?;

    // Update leaker profile if author is known
    if let Some(username) = author {
        if !username.is_empty() {
            update_leaker_profile(pool, username, &secret.secret_type).await?;
        }
    }

    Ok(())
}

/// Update a leaker's profile with the new finding.
async fn update_leaker_profile(
    pool: &SqlitePool,
    username: &str,
    secret_type: &SecretType,
) -> Result<()> {
    let severity = secret_type.severity() as f64;

    sqlx::query(
        r#"
        INSERT INTO leaker_profiles (github_username, total_leaks, unique_secrets, repos_affected, severity_score)
        VALUES (?1, 1, 1, 1, ?2)
        ON CONFLICT(github_username) DO UPDATE SET
            total_leaks = leaker_profiles.total_leaks + 1,
            severity_score = leaker_profiles.severity_score + ?2,
            last_leak_at = datetime('now')
        "#,
    )
    .bind(username)
    .bind(severity)
    .execute(pool)
    .await?;

    // Recalculate unique_secrets and repos_affected from occurrences
    sqlx::query(
        r#"
        UPDATE leaker_profiles SET
            unique_secrets = (
                SELECT COUNT(DISTINCT secret_hash) FROM secret_occurrences WHERE author = ?1
            ),
            repos_affected = (
                SELECT COUNT(DISTINCT source_repo) FROM secret_occurrences WHERE author = ?1
            )
        WHERE github_username = ?1
        "#,
    )
    .bind(username)
    .execute(pool)
    .await?;

    Ok(())
}

/// Get secrets that appear in multiple repositories (cross-repo leaks).
pub async fn get_cross_repo_secrets(pool: &SqlitePool, min_repos: i64) -> Result<Vec<CrossRepoSecret>> {
    let rows = sqlx::query_as::<_, CrossRepoSecretRow>(
        r#"
        SELECT secret_hash,
               COUNT(DISTINCT source_repo) as repo_count,
               GROUP_CONCAT(DISTINCT source_repo) as repos
        FROM secret_occurrences
        GROUP BY secret_hash
        HAVING repo_count >= ?1
        ORDER BY repo_count DESC
        "#,
    )
    .bind(min_repos)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| CrossRepoSecret {
            secret_hash: r.secret_hash,
            repo_count: r.repo_count,
            repos: r.repos.split(',').map(String::from).collect(),
        })
        .collect())
}

/// Get the top leakers by severity score.
pub async fn get_top_leakers(pool: &SqlitePool, limit: i64) -> Result<Vec<LeakerProfile>> {
    let rows = sqlx::query_as::<_, LeakerProfileRow>(
        r#"
        SELECT github_username, total_leaks, unique_secrets, repos_affected, severity_score,
               first_leak_at, last_leak_at
        FROM leaker_profiles
        ORDER BY severity_score DESC
        LIMIT ?1
        "#,
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| LeakerProfile {
            github_username: r.github_username,
            total_leaks: r.total_leaks,
            unique_secrets: r.unique_secrets,
            repos_affected: r.repos_affected,
            severity_score: r.severity_score,
            first_leak_at: r.first_leak_at,
            last_leak_at: r.last_leak_at,
        })
        .collect())
}

/// Track all occurrences from a batch of secrets.
pub async fn track_batch(pool: &SqlitePool, secrets: &[FoundSecret]) -> Result<usize> {
    let mut tracked = 0;

    for secret in secrets {
        // Attempt to extract author from source URL (GitHub URLs contain commits by users)
        // For now, we don't have author info from code search — it needs git blame
        let author: Option<&str> = None;

        if let Err(e) = track_occurrence(pool, secret, author).await {
            tracing::warn!("Failed to track occurrence: {e}");
            continue;
        }
        tracked += 1;
    }

    Ok(tracked)
}

/// Compute a deduplication score indicating how many times this exact secret
/// has been seen across different locations.
pub async fn get_dedup_count(pool: &SqlitePool, value: &str) -> Result<i64> {
    let hash = hash_secret(value);

    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM secret_occurrences WHERE secret_hash = ?1",
    )
    .bind(&hash)
    .fetch_one(pool)
    .await?;

    Ok(count)
}

// ── Internal types ───────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct CrossRepoSecret {
    pub secret_hash: String,
    pub repo_count: i64,
    pub repos: Vec<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct CrossRepoSecretRow {
    secret_hash: String,
    repo_count: i64,
    repos: String,
}

#[derive(Debug, Clone)]
pub struct LeakerProfile {
    pub github_username: String,
    pub total_leaks: i64,
    pub unique_secrets: i64,
    pub repos_affected: i64,
    pub severity_score: f64,
    pub first_leak_at: String,
    pub last_leak_at: String,
}

#[derive(Debug, sqlx::FromRow)]
struct LeakerProfileRow {
    github_username: String,
    total_leaks: i64,
    unique_secrets: i64,
    repos_affected: i64,
    severity_score: f64,
    first_leak_at: String,
    last_leak_at: String,
}
