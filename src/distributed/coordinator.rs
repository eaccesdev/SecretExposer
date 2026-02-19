use anyhow::Result;
use sqlx::SqlitePool;

use crate::scanner::patterns::PATTERNS;
use crate::scanner::query_builder::{self, SmartQuery};

/// The coordinator distributes search queries into a job queue
/// for workers to consume in parallel.
pub struct DistributedCoordinator {
    pool: SqlitePool,
    worker_id: String,
}

impl DistributedCoordinator {
    pub fn new(pool: SqlitePool, worker_id: String) -> Self {
        Self { pool, worker_id }
    }

    /// Populate the job queue with search queries from all patterns.
    /// Uses smart query generation to prioritize high-yield queries.
    pub async fn distribute_queries(&self) -> Result<usize> {
        let smart_queries = query_builder::generate_smart_queries(&self.pool).await?;

        let mut enqueued = 0;
        for sq in &smart_queries {
            if self.enqueue_search_job(&sq.query, &sq.secret_type, sq.priority).await? {
                enqueued += 1;
            }
        }

        tracing::info!("Coordinator enqueued {} search jobs", enqueued);
        Ok(enqueued)
    }

    /// Populate the job queue with static queries from PATTERNS.
    pub async fn distribute_static_queries(&self) -> Result<usize> {
        let mut enqueued = 0;

        for pattern in PATTERNS.iter() {
            for query in &pattern.github_queries {
                let payload = serde_json::json!({
                    "query": query,
                    "secret_type": pattern.secret_type.as_str(),
                })
                .to_string();

                let inserted = sqlx::query_scalar::<_, i64>(
                    r#"
                    INSERT INTO job_queue (job_type, payload, priority, status)
                    VALUES ('search_query', ?1, 5, 'pending')
                    ON CONFLICT(job_type, payload) DO NOTHING
                    RETURNING id
                    "#,
                )
                .bind(&payload)
                .fetch_optional(&self.pool)
                .await?;

                if inserted.is_some() {
                    enqueued += 1;
                }
            }
        }

        tracing::info!("Coordinator enqueued {} static search jobs", enqueued);
        Ok(enqueued)
    }

    /// Enqueue a single search job.
    async fn enqueue_search_job(
        &self,
        query: &str,
        secret_type: &str,
        priority: u32,
    ) -> Result<bool> {
        let payload = serde_json::json!({
            "query": query,
            "secret_type": secret_type,
        })
        .to_string();

        let inserted = sqlx::query_scalar::<_, i64>(
            r#"
            INSERT INTO job_queue (job_type, payload, priority, status)
            VALUES ('search_query', ?1, ?2, 'pending')
            ON CONFLICT(job_type, payload) DO UPDATE SET
                priority = MIN(job_queue.priority, ?2)
            RETURNING id
            "#,
        )
        .bind(&payload)
        .bind(priority as i64)
        .fetch_optional(&self.pool)
        .await?;

        Ok(inserted.is_some())
    }

    /// Enqueue validation jobs for all active secrets.
    pub async fn distribute_validation_jobs(&self) -> Result<usize> {
        let secrets = sqlx::query_as::<_, (i64, String, Option<String>)>(
            "SELECT id, secret_type, secret_value FROM secrets WHERE status = 'active' AND secret_value IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut enqueued = 0;
        for (id, secret_type, _value) in &secrets {
            let payload = serde_json::json!({
                "secret_id": id,
                "secret_type": secret_type,
            })
            .to_string();

            let inserted = sqlx::query_scalar::<_, i64>(
                r#"
                INSERT INTO job_queue (job_type, payload, priority, status)
                VALUES ('validate_secret', ?1, 3, 'pending')
                ON CONFLICT(job_type, payload) DO NOTHING
                RETURNING id
                "#,
            )
            .bind(&payload)
            .fetch_optional(&self.pool)
            .await?;

            if inserted.is_some() {
                enqueued += 1;
            }
        }

        tracing::info!("Coordinator enqueued {} validation jobs", enqueued);
        Ok(enqueued)
    }

    /// Get job queue statistics.
    pub async fn get_stats(&self) -> Result<QueueStats> {
        let pending = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM job_queue WHERE status = 'pending'",
        )
        .fetch_one(&self.pool)
        .await?;

        let running = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM job_queue WHERE status = 'running'",
        )
        .fetch_one(&self.pool)
        .await?;

        let completed = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM job_queue WHERE status = 'completed'",
        )
        .fetch_one(&self.pool)
        .await?;

        let failed = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM job_queue WHERE status = 'failed'",
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(QueueStats {
            pending,
            running,
            completed,
            failed,
        })
    }

    /// Reset stale jobs (claimed but not completed after timeout).
    pub async fn reset_stale_jobs(&self, timeout_minutes: i64) -> Result<u64> {
        let result = sqlx::query(
            r#"
            UPDATE job_queue
            SET status = 'pending', worker_id = NULL, claimed_at = NULL
            WHERE status IN ('claimed', 'running')
              AND claimed_at < datetime('now', ?1 || ' minutes')
              AND retry_count < max_retries
            "#,
        )
        .bind((-timeout_minutes).to_string())
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }
}

#[derive(Debug, Clone)]
pub struct QueueStats {
    pub pending: i64,
    pub running: i64,
    pub completed: i64,
    pub failed: i64,
}

impl std::fmt::Display for QueueStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Queue: {} pending, {} running, {} completed, {} failed",
            self.pending, self.running, self.completed, self.failed
        )
    }
}
