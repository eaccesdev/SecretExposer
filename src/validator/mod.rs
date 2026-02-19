pub mod validators;

use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::scanner::types::FoundSecret;

/// Validation result for a secret.
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub is_live: bool,
    pub validation_type: String,
    pub response_info: serde_json::Value,
}

/// Validate discovered secrets against their respective APIs.
/// Returns the count of live secrets found.
pub async fn validate_secrets(
    pool: &SqlitePool,
    config: &AppConfig,
    secrets: &[FoundSecret],
) -> Result<usize> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("Mozilla/5.0 (compatible; security-research)");

    if let Some(ref proxy_url) = config.proxy.url {
        builder = builder.proxy(reqwest::Proxy::all(proxy_url)?);
    }

    let client = builder.build()?;

    let mut live_count = 0;

    for secret in secrets {
        let result = validators::validate_secret(&client, secret).await;

        match result {
            Ok(Some(vr)) => {
                if vr.is_live {
                    live_count += 1;
                    println!(
                        "  {} {} is {} — {}",
                        style("🔴").red(),
                        style(secret.secret_type.display_name()).yellow(),
                        style("LIVE").red().bold(),
                        vr.response_info.get("identity")
                            .and_then(|v| v.as_str())
                            .unwrap_or("confirmed active"),
                    );
                } else {
                    println!(
                        "  {} {} is {}",
                        style("⚪").dim(),
                        style(secret.secret_type.display_name()).dim(),
                        style("DEAD/REVOKED").dim(),
                    );
                }

                // Store validation result
                let hash = crate::scanner::patterns::hash_secret(&secret.value);
                let secret_row = sqlx::query_scalar::<_, i64>(
                    "SELECT id FROM secrets WHERE secret_hash = ?1"
                )
                .bind(&hash)
                .fetch_optional(pool)
                .await?;

                if let Some(secret_id) = secret_row {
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
                    .execute(pool)
                    .await?;

                    // Update secret status based on validation
                    if !vr.is_live {
                        sqlx::query("UPDATE secrets SET status = 'revoked' WHERE id = ?1 AND status = 'active'")
                            .bind(secret_id)
                            .execute(pool)
                            .await?;
                    }
                }
            }
            Ok(None) => {
                // No validator for this type
                tracing::debug!("No validator for {}", secret.secret_type.as_str());
            }
            Err(e) => {
                tracing::warn!("Validation error for {}: {}", secret.secret_type.as_str(), e);
            }
        }

        // Rate limit between validations
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }

    Ok(live_count)
}
