use anyhow::Result;
use sqlx::SqlitePool;
use std::collections::HashMap;

use crate::scanner::patterns::PATTERNS;

/// A smart query with priority and metadata.
#[derive(Debug, Clone)]
pub struct SmartQuery {
    pub query: String,
    pub secret_type: String,
    pub priority: u32, // lower = higher priority
    pub strategy: QueryStrategy,
}

/// Strategy used to generate this query.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryStrategy {
    /// Standard pattern-derived query
    Standard,
    /// Date-filtered incremental query
    DateFiltered { since: String },
    /// Filename combination variant
    FilenameCombo,
    /// High-yield rotation (proven queries)
    HighYield,
    /// New exploration (untested queries)
    Exploration,
}

/// Generate smart queries based on performance data and rotation strategy.
pub async fn generate_smart_queries(pool: &SqlitePool) -> Result<Vec<SmartQuery>> {
    let mut queries = Vec::new();

    // 1. Load performance data for existing queries
    let perf_data = get_query_performance_map(pool).await?;

    // 2. Generate standard queries from patterns
    for pattern in PATTERNS.iter() {
        for github_query in &pattern.github_queries {
            let perf = perf_data.get(*github_query);
            let priority = calculate_priority(perf);

            // Check cooldown
            if let Some(p) = perf {
                if let Some(ref cooldown) = p.cooldown_until {
                    // Compare using matching format (SQLite datetime format)
                    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
                    if cooldown.as_str() > now.as_str() {
                        continue; // Skip queries in cooldown
                    }
                }
            }

            queries.push(SmartQuery {
                query: github_query.to_string(),
                secret_type: pattern.secret_type.as_str().to_string(),
                priority,
                strategy: QueryStrategy::Standard,
            });
        }
    }

    // 3. Generate high-yield variants (queries that previously found secrets)
    let high_yield = get_high_yield_queries(pool).await?;
    for (query, hit_rate) in &high_yield {
        // Create filename combination variants
        let filename_combos = generate_filename_combos(query);
        for combo in filename_combos {
            let priority = (100.0 / (hit_rate + 0.1)) as u32;
            queries.push(SmartQuery {
                query: combo,
                secret_type: "mixed".to_string(),
                priority: priority.min(10),
                strategy: QueryStrategy::FilenameCombo,
            });
        }
    }

    // 4. Generate date-filtered variants for recent content
    let date_queries = generate_date_filtered_queries(&queries);
    queries.extend(date_queries);

    // 5. Sort by priority (lower = higher priority)
    queries.sort_by_key(|q| q.priority);

    // 6. Deduplicate by query string
    let mut seen = std::collections::HashSet::new();
    queries.retain(|q| seen.insert(q.query.clone()));

    Ok(queries)
}

/// Sort and select the best queries for a scan round, respecting limits.
pub fn select_queries_for_round(queries: &[SmartQuery], max_queries: usize) -> Vec<&SmartQuery> {
    queries.iter().take(max_queries).collect()
}

/// Update query performance after a scan.
pub async fn update_query_performance(
    pool: &SqlitePool,
    query: &str,
    secrets_found: i64,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO query_performance (query, times_used, secrets_found, hit_rate, last_used_at)
        VALUES (?1, 1, ?2, ?2 * 1.0, datetime('now'))
        ON CONFLICT(query) DO UPDATE SET
            times_used = query_performance.times_used + 1,
            secrets_found = query_performance.secrets_found + ?2,
            hit_rate = (query_performance.secrets_found + ?2) * 1.0 / (query_performance.times_used + 1),
            last_used_at = datetime('now')
        "#,
    )
    .bind(query)
    .bind(secrets_found)
    .execute(pool)
    .await?;

    Ok(())
}

/// Set cooldown on a query that returned zero results (rotation).
pub async fn cooldown_query(pool: &SqlitePool, query: &str, hours: i64) -> Result<()> {
    sqlx::query(
        r#"
        UPDATE query_performance
        SET cooldown_until = datetime('now', ?2 || ' hours')
        WHERE query = ?1
        "#,
    )
    .bind(query)
    .bind(format!("+{}", hours))
    .execute(pool)
    .await?;

    Ok(())
}

// ── Helpers ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct QueryPerf {
    times_used: i64,
    secrets_found: i64,
    hit_rate: f64,
    cooldown_until: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct QueryPerfRow {
    query: String,
    times_used: i64,
    secrets_found: i64,
    hit_rate: f64,
    cooldown_until: Option<String>,
}

async fn get_query_performance_map(pool: &SqlitePool) -> Result<HashMap<String, QueryPerf>> {
    let rows = sqlx::query_as::<_, QueryPerfRow>(
        "SELECT query, times_used, secrets_found, hit_rate, cooldown_until FROM query_performance",
    )
    .fetch_all(pool)
    .await?;

    let map: HashMap<String, QueryPerf> = rows
        .into_iter()
        .map(|r| {
            (
                r.query,
                QueryPerf {
                    times_used: r.times_used,
                    secrets_found: r.secrets_found,
                    hit_rate: r.hit_rate,
                    cooldown_until: r.cooldown_until,
                },
            )
        })
        .collect();

    Ok(map)
}

async fn get_high_yield_queries(pool: &SqlitePool) -> Result<Vec<(String, f64)>> {
    let rows = sqlx::query_as::<_, (String, f64)>(
        r#"
        SELECT query, hit_rate FROM query_performance
        WHERE secrets_found > 0 AND hit_rate > 0.1
        ORDER BY hit_rate DESC
        LIMIT 50
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

fn calculate_priority(perf: Option<&QueryPerf>) -> u32 {
    match perf {
        None => 5, // Unknown queries get medium priority (exploration)
        Some(p) => {
            if p.secrets_found == 0 && p.times_used > 3 {
                9 // Low priority for consistently empty queries
            } else if p.hit_rate > 0.5 {
                1 // Highest priority for high-hit-rate queries
            } else if p.hit_rate > 0.2 {
                2
            } else if p.hit_rate > 0.1 {
                3
            } else if p.hit_rate > 0.0 {
                4
            } else {
                7 // Low priority for zero-yield queries
            }
        }
    }
}

/// Generate filename-based combo variants from a base query.
/// e.g., "AKIA extension:env" → ["AKIA extension:yml", "AKIA extension:cfg", ...]
fn generate_filename_combos(query: &str) -> Vec<String> {
    let extensions = ["env", "yml", "yaml", "json", "cfg", "properties", "conf", "ini", "toml", "xml"];
    let filenames = [".env", "config", "settings", "secrets", "credentials", "application"];

    let mut combos = Vec::new();

    // Try swapping extensions
    if let Some(ext_pos) = query.find("extension:") {
        let before = &query[..ext_pos];
        for ext in &extensions {
            let new_query = format!("{}extension:{}", before, ext);
            if new_query != query {
                combos.push(new_query);
            }
        }
    }

    // Add filename variants (only for queries without filename: already)
    if !query.contains("filename:") && !query.contains("path:") {
        let base = query.split(" extension:").next().unwrap_or(query);
        for filename in &filenames {
            combos.push(format!("{} filename:{}", base.trim(), filename));
        }
    }

    combos
}

/// Generate date-filtered query variants to catch only recent leaks.
fn generate_date_filtered_queries(queries: &[SmartQuery]) -> Vec<SmartQuery> {
    let yesterday = (chrono::Utc::now() - chrono::Duration::days(1))
        .format("%Y-%m-%d")
        .to_string();
    let last_week = (chrono::Utc::now() - chrono::Duration::days(7))
        .format("%Y-%m-%d")
        .to_string();

    let mut date_queries = Vec::new();

    // Only create date-filtered variants for standard high-priority queries
    for q in queries.iter().filter(|q| q.priority <= 3 && q.strategy == QueryStrategy::Standard) {
        // "pushed last week" variant
        date_queries.push(SmartQuery {
            query: format!("{} pushed:>{}", q.query, last_week),
            secret_type: q.secret_type.clone(),
            priority: q.priority.saturating_sub(1), // Slightly higher priority
            strategy: QueryStrategy::DateFiltered { since: last_week.clone() },
        });

        // "created yesterday" variant (freshest content)
        date_queries.push(SmartQuery {
            query: format!("{} created:>{}", q.query, yesterday),
            secret_type: q.secret_type.clone(),
            priority: 1, // Highest priority
            strategy: QueryStrategy::DateFiltered { since: yesterday.clone() },
        });
    }

    date_queries
}
