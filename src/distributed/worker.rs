use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::github::auth::PatPool;
use crate::github::client::GitHubClient;
use crate::scanner::patterns;

/// A distributed worker that polls the job queue and processes search/validation jobs.
pub struct DistributedWorker {
    pool: SqlitePool,
    worker_id: String,
    config: AppConfig,
}

#[derive(Debug, sqlx::FromRow)]
struct JobRow {
    id: i64,
    job_type: String,
    payload: String,
    priority: i64,
    retry_count: i64,
}

impl DistributedWorker {
    pub fn new(pool: SqlitePool, worker_id: String, config: AppConfig) -> Self {
        Self {
            pool,
            worker_id,
            config,
        }
    }

    /// Run the worker loop: claim jobs, process them, repeat.
    pub async fn run(&self, max_jobs: Option<usize>) -> Result<usize> {
        let mut processed = 0;
        let mut empty_polls = 0;

        loop {
            // Claim the next available job
            let job = self.claim_next_job().await?;

            match job {
                Some(job) => {
                    empty_polls = 0; // Reset on successful claim
                    tracing::info!(
                        "Worker {} claimed job #{} ({})",
                        self.worker_id,
                        job.id,
                        job.job_type
                    );

                    // Mark as running
                    self.update_job_status(job.id, "running").await?;

                    // Process the job
                    let result = match job.job_type.as_str() {
                        "search_query" => self.process_search_job(&job).await,
                        "validate_secret" => self.process_validation_job(&job).await,
                        "file_fetch" => self.process_file_fetch_job(&job).await,
                        other => {
                            tracing::warn!("Unknown job type: {other}");
                            Err(anyhow::anyhow!("Unknown job type: {other}"))
                        }
                    };

                    match result {
                        Ok(result_json) => {
                            self.complete_job(job.id, &result_json).await?;
                            processed += 1;
                        }
                        Err(e) => {
                            tracing::warn!("Job #{} failed: {e}", job.id);
                            self.fail_job(job.id, &e.to_string()).await?;
                        }
                    }

                    // Check max_jobs limit
                    if let Some(max) = max_jobs {
                        if processed >= max {
                            break;
                        }
                    }
                }
                None => {
                    // No jobs available — wait and retry
                    empty_polls += 1;
                    tracing::debug!("No jobs available (poll {}), waiting...", empty_polls);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

                    // If we have max_jobs, exit after 3 consecutive empty polls
                    if max_jobs.is_some() && empty_polls >= 3 {
                        break;
                    }
                }
            }
        }

        Ok(processed)
    }

    /// Claim the next pending job (atomic claim with worker_id).
    async fn claim_next_job(&self) -> Result<Option<JobRow>> {
        // Use a transaction for atomic claim
        let job = sqlx::query_as::<_, JobRow>(
            r#"
            UPDATE job_queue
            SET status = 'claimed',
                worker_id = ?1,
                claimed_at = datetime('now')
            WHERE id = (
                SELECT id FROM job_queue
                WHERE status = 'pending'
                ORDER BY priority ASC, created_at ASC
                LIMIT 1
            )
            RETURNING id, job_type, payload, priority, retry_count
            "#,
        )
        .bind(&self.worker_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(job)
    }

    /// Process a search query job.
    async fn process_search_job(&self, job: &JobRow) -> Result<String> {
        let payload: serde_json::Value = serde_json::from_str(&job.payload)?;
        let query = payload
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'query' in job payload"))?;

        if self.config.github.pats.is_empty() {
            return Err(anyhow::anyhow!("No GitHub PATs configured"));
        }

        let pat_pool = PatPool::new(self.config.github.pats.clone());
        let client = GitHubClient::new(pat_pool, self.config.proxy.url.as_deref())?;

        let mut total_found = 0;

        // Search (single page per job for granularity)
        let response = client.search_code(query, 1, 100).await?;

        for item in &response.items {
            let content = match client
                .get_file_content(&item.repository.full_name, &item.path)
                .await
            {
                Ok(c) => c,
                Err(_) => continue,
            };

            let secrets = patterns::scan_text(
                &content,
                Some(&item.html_url),
                Some(&item.repository.full_name),
                Some(&item.path),
            );

            if !secrets.is_empty() {
                // Store found secrets
                for secret in &secrets {
                    let hash = patterns::hash_secret(&secret.value);

                    let store_value =
                        if secret.secret_type == crate::scanner::types::SecretType::Telegram {
                            Some(secret.value.as_str())
                        } else {
                            None
                        };

                    match crate::db::queries::upsert_secret(
                        &self.pool,
                        &secret.secret_type.as_str(),
                        &hash,
                        store_value,
                        secret.source_url.as_deref(),
                        secret.source_repo.as_deref(),
                        secret.source_file.as_deref(),
                        secret.source_line.map(|l| l as i64),
                        secret.context.as_deref(),
                    )
                    .await
                    {
                        Ok(_) => total_found += 1,
                        Err(e) => tracing::warn!("Failed to store secret: {e}"),
                    }
                }

                println!(
                    "  {} Worker {} found {} secret(s) in {}/{}",
                    style("FOUND").red().bold(),
                    style(&self.worker_id).cyan(),
                    secrets.len(),
                    item.repository.full_name,
                    item.path,
                );
            }

            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }

        // Update query performance
        crate::scanner::query_builder::update_query_performance(
            &self.pool,
            query,
            total_found,
        )
        .await?;

        Ok(serde_json::json!({
            "query": query,
            "results": response.items.len(),
            "secrets_found": total_found,
        })
        .to_string())
    }

    /// Process a secret validation job.
    async fn process_validation_job(&self, job: &JobRow) -> Result<String> {
        let payload: serde_json::Value = serde_json::from_str(&job.payload)?;
        let secret_id = payload
            .get("secret_id")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| anyhow::anyhow!("Missing 'secret_id' in job payload"))?;

        // Fetch the secret from DB
        let secret_row = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT secret_type, secret_value FROM secrets WHERE id = ?1",
        )
        .bind(secret_id)
        .fetch_optional(&self.pool)
        .await?;

        let (secret_type, secret_value) = secret_row
            .ok_or_else(|| anyhow::anyhow!("Secret #{} not found", secret_id))?;

        let value = secret_value
            .ok_or_else(|| anyhow::anyhow!("Secret #{} has no stored value", secret_id))?;

        // Build a FoundSecret for the validator
        let found = crate::scanner::types::FoundSecret {
            secret_type: crate::scanner::types::SecretType::from_str(&secret_type),
            value,
            source_url: None,
            source_repo: None,
            source_file: None,
            source_line: None,
            context: None,
        };

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("Mozilla/5.0 (compatible; security-research)")
            .build()?;

        let result = crate::validator::validators::validate_secret(&client, &found).await?;

        let result_json = match result {
            Some(vr) => {
                // Store validation result
                let info_json = serde_json::to_string(&vr.response_info)?;
                sqlx::query(
                    r#"INSERT INTO validation_results (secret_id, is_live, validation_type, response_info)
                       VALUES (?1, ?2, ?3, ?4)
                       ON CONFLICT(secret_id, validation_type) DO UPDATE SET
                           is_live = ?2,
                           response_info = ?4,
                           validated_at = datetime('now')"#,
                )
                .bind(secret_id)
                .bind(vr.is_live as i64)
                .bind(&vr.validation_type)
                .bind(&info_json)
                .execute(&self.pool)
                .await?;

                serde_json::json!({
                    "secret_id": secret_id,
                    "is_live": vr.is_live,
                    "validation_type": vr.validation_type,
                })
            }
            None => {
                serde_json::json!({
                    "secret_id": secret_id,
                    "result": "no_validator",
                })
            }
        };

        Ok(result_json.to_string())
    }

    /// Process a file fetch job (fetch and scan a specific file).
    async fn process_file_fetch_job(&self, job: &JobRow) -> Result<String> {
        let payload: serde_json::Value = serde_json::from_str(&job.payload)?;
        let repo = payload
            .get("repo")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'repo' in payload"))?;
        let path = payload
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'path' in payload"))?;

        let pat_pool = PatPool::new(self.config.github.pats.clone());
        let client = GitHubClient::new(pat_pool, self.config.proxy.url.as_deref())?;

        let content = client.get_file_content(repo, path).await?;
        let secrets = patterns::scan_text(&content, None, Some(repo), Some(path));

        // Store any found secrets
        for secret in &secrets {
            let hash = patterns::hash_secret(&secret.value);
            match crate::db::queries::upsert_secret(
                &self.pool,
                &secret.secret_type.as_str(),
                &hash,
                None,
                secret.source_url.as_deref(),
                secret.source_repo.as_deref(),
                secret.source_file.as_deref(),
                secret.source_line.map(|l| l as i64),
                secret.context.as_deref(),
            )
            .await
            {
                Ok(_) => {}
                Err(e) => tracing::warn!("Failed to store secret from file fetch: {e}"),
            }
        }

        Ok(serde_json::json!({
            "repo": repo,
            "path": path,
            "secrets_found": secrets.len(),
        })
        .to_string())
    }

    /// Update job status.
    async fn update_job_status(&self, job_id: i64, status: &str) -> Result<()> {
        sqlx::query("UPDATE job_queue SET status = ?1 WHERE id = ?2")
            .bind(status)
            .bind(job_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Mark job as completed.
    async fn complete_job(&self, job_id: i64, result: &str) -> Result<()> {
        sqlx::query(
            "UPDATE job_queue SET status = 'completed', result = ?1, completed_at = datetime('now') WHERE id = ?2",
        )
        .bind(result)
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Mark job as failed, incrementing retry count.
    async fn fail_job(&self, job_id: i64, error: &str) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE job_queue SET
                status = CASE
                    WHEN retry_count + 1 >= max_retries THEN 'failed'
                    ELSE 'pending'
                END,
                result = ?1,
                retry_count = retry_count + 1,
                worker_id = NULL,
                claimed_at = NULL
            WHERE id = ?2
            "#,
        )
        .bind(error)
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
