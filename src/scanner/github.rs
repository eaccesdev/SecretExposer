use anyhow::Result;
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use sqlx::SqlitePool;

use super::patterns::{self, PATTERNS};
use super::types::FoundSecret;
use crate::cli::ScanArgs;
use crate::config::AppConfig;
use crate::github::auth::PatPool;
use crate::github::client::GitHubClient;

/// Scan GitHub code search for exposed secrets.
pub async fn scan_github(
    pool: &SqlitePool,
    config: &AppConfig,
    _args: &ScanArgs,
) -> Result<Vec<FoundSecret>> {
    if config.github.pats.is_empty() {
        anyhow::bail!(
            "No GitHub PATs configured. Set github.pats in config.toml or SECRET_EXPOSER_GITHUB_PATS env var."
        );
    }

    let pat_pool = PatPool::new(config.github.pats.clone());
    let client = GitHubClient::new(pat_pool, config.proxy.url.as_deref())?;

    println!(
        "{} Starting GitHub scan with {} PAT(s)",
        style("⚡").yellow(),
        style(client.pat_pool.len()).green().bold(),
    );

    let mut all_secrets = Vec::new();
    let mut pending_alerts: Vec<FoundSecret> = Vec::new();
    let mut total_new: usize = 0;
    let alert_batch_size: usize = 5; // send a Telegram batch every N new secrets (small to avoid 4096 char limit)

    // Collect all queries across all secret types
    let queries: Vec<(&str, &super::types::SecretType)> = PATTERNS
        .iter()
        .flat_map(|p| {
            p.github_queries
                .iter()
                .map(move |q| (*q, &p.secret_type))
        })
        .collect();

    let pb = ProgressBar::new(queries.len() as u64);
    pb.set_style(
        ProgressStyle::with_template(
            "  {spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} queries ({msg})",
        )
        .unwrap()
        .progress_chars("━╸─"),
    );

    for (query, expected_type) in &queries {
        pb.set_message(format!("{}: {}", expected_type.as_str(), &query[..query.len().min(30)]));

        // Check if we have scan state for incremental scanning
        let scan_state = crate::db::queries::get_scan_state(pool, query).await?;

        // Build query with date filter for incremental scans
        let full_query = if let Some(ref state) = scan_state {
            if let Some(ref last_indexed) = state.last_result_indexed_at {
                // Only get results newer than our last scan
                let date_part = &last_indexed[..10]; // YYYY-MM-DD
                format!("{query} pushed:>{date_part}")
            } else {
                query.to_string()
            }
        } else {
            query.to_string()
        };

        // Paginate (up to 10 pages)
        let start_page = 1u32;
        let max_pages = 10u32;

        for page in start_page..=max_pages {
            let result = client.search_code(&full_query, page, 100).await;

            match result {
                Ok(response) => {
                    if response.items.is_empty() {
                        break;
                    }

                    for item in &response.items {
                        // Fetch full file content
                        let content = match client
                            .get_file_content(&item.repository.full_name, &item.path)
                            .await
                        {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::debug!(
                                    "Failed to fetch {}/{}: {e}",
                                    item.repository.full_name,
                                    item.path
                                );
                                continue;
                            }
                        };

                        // Scan the content for all secret types
                        let secrets = patterns::scan_text(
                            &content,
                            Some(&item.html_url),
                            Some(&item.repository.full_name),
                            Some(&item.path),
                        );

                        if !secrets.is_empty() {
                            pb.suspend(|| {
                                for s in &secrets {
                                    println!(
                                        "  {} {} in {}/{} (line {})",
                                        style("FOUND").red().bold(),
                                        style(s.secret_type.display_name()).yellow(),
                                        style(&item.repository.full_name).cyan(),
                                        &item.path,
                                        s.source_line.unwrap_or(0),
                                    );
                                }
                            });

                            // ── Immediate store per-file ──
                            for secret in &secrets {
                                let hash = patterns::hash_secret(&secret.value);
                                let existed = crate::db::queries::secret_exists(pool, &hash).await.unwrap_or(true);

                                // Store value for validatable types (not just Telegram)
                                let store_value = if is_validatable(&secret.secret_type) {
                                    Some(secret.value.as_str())
                                } else {
                                    None
                                };

                                if let Err(e) = crate::db::queries::upsert_secret(
                                    pool,
                                    &secret.secret_type.as_str(),
                                    &hash,
                                    store_value,
                                    secret.source_url.as_deref(),
                                    secret.source_repo.as_deref(),
                                    secret.source_file.as_deref(),
                                    secret.source_line.map(|l| l as i64),
                                    secret.context.as_deref(),
                                ).await {
                                    tracing::warn!("Failed to store secret: {e}");
                                }

                                if !existed {
                                    total_new += 1;
                                    pending_alerts.push(secret.clone());
                                }
                            }

                            // ── Flush Telegram batch if enough new secrets ──
                            if pending_alerts.len() >= alert_batch_size && config.monitoring.is_active() {
                                pb.suspend(|| {
                                    let _ = flush_telegram_alerts(config, &pending_alerts, total_new);
                                });
                                pending_alerts.clear();
                            }
                        }

                        all_secrets.extend(secrets);

                        // Small delay between file fetches (separate from search rate limit)
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }

                    // Update scan state
                    crate::db::queries::upsert_scan_state(
                        pool,
                        query,
                        page as i64,
                        Some(&chrono::Utc::now().to_rfc3339()),
                    )
                    .await?;

                    // If fewer results than per_page, no more pages
                    if response.items.len() < 100 {
                        break;
                    }

                    // Rate limit delay between pages (~2s per request)
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Err(e) => {
                    tracing::warn!("Search query failed: {e}");
                    break;
                }
            }
        }

        pb.inc(1);
    }

    // ── Flush remaining alerts ──
    if !pending_alerts.is_empty() && config.monitoring.is_active() {
        let _ = flush_telegram_alerts(config, &pending_alerts, total_new);
    }

    pb.finish_with_message("done");
    Ok(all_secrets)
}

/// Check if a secret type has an API validator that needs the raw value.
pub fn is_validatable(st: &super::types::SecretType) -> bool {
    use super::types::SecretType;
    matches!(
        st,
        SecretType::Telegram
            | SecretType::GitHubPat
            | SecretType::GitHubFinePat
            | SecretType::SlackBot
            | SecretType::SlackUserToken
            | SecretType::DiscordBot
            | SecretType::StripeLiveKey
            | SecretType::StripeTestKey
            | SecretType::OpenAiApiKey
            | SecretType::AnthropicApiKey
            | SecretType::SendgridApiKey
            | SecretType::GitLabPat
            | SecretType::HerokuApiKey
            | SecretType::DatadogApiKey
            | SecretType::MailgunApiKey
            | SecretType::MapboxAccessToken
            | SecretType::NpmToken
            | SecretType::CloudflareApiKey
            | SecretType::DigitalOceanToken
    )
}

/// Send a batch of newly found secrets to Telegram (fire-and-forget from sync context).
fn flush_telegram_alerts(
    config: &AppConfig,
    secrets: &[FoundSecret],
    total_new: usize,
) {
    let mon = &config.monitoring;
    let bot_token = match mon.bot_token.as_deref() {
        Some(t) => t.to_string(),
        None => return,
    };
    let chat_id = match mon.chat_id {
        Some(id) => id,
        None => return,
    };
    let include_raw = mon.include_raw_value;
    let silent = mon.silent;

    // Build a compact batch message
    let now = chrono::Utc::now().format("%H:%M:%S UTC");
    let mut msg = format!(
        "\u{1f6a8} <b>New Secrets Found</b> ({} batch, {} total new)\n{} {}\n\n",
        secrets.len(),
        total_new,
        "\u{1f552}",
        now,
    );

    for (i, secret) in secrets.iter().enumerate() {
        let severity = secret.secret_type.severity();
        let sev_label = match severity {
            5 => "\u{1f534}CRIT",
            4 => "\u{1f7e0}HIGH",
            3 => "\u{1f7e1}MED",
            2 => "\u{1f535}LOW",
            _ => "\u{26aa}INFO",
        };

        let display_value = if include_raw {
            secret.value.clone()
        } else {
            secret.redacted_value()
        };
        let source = if let Some(ref repo) = secret.source_repo {
            let file = secret.source_file.as_deref().unwrap_or("?");
            let line = secret.source_line.unwrap_or(0);
            format!("{repo}/{file}:{line}")
        } else {
            secret.source_display()
        };

        msg.push_str(&format!(
            "<b>#{}</b> {} {} {}\n  <code>{}</code>\n  {}\n\n",
            i + 1,
            sev_label,
            secret.secret_type.emoji(),
            html_escape(secret.secret_type.display_name()),
            html_escape(&display_value),
            html_escape(&truncate_str(&source, 80)),
        ));

        // If approaching Telegram's 4096 limit, send this message and start a new one
        if msg.len() > 3600 {
            // Send what we have so far
            let send_url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
            let partial_body = serde_json::json!({
                "chat_id": chat_id,
                "text": msg,
                "parse_mode": "HTML",
                "disable_web_page_preview": true,
                "disable_notification": silent,
            });
            let handle = std::thread::spawn(move || {
                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(15))
                    .build();
                if let Ok(client) = client {
                    let _ = client.post(&send_url).json(&partial_body).send();
                }
            });
            let _ = handle.join();

            // Start fresh for remaining secrets
            msg = format!(
                "\u{1f6a8} <b>Continued…</b> ({} total new)\n\n",
                total_new,
            );
        }
    }

    // Synchronous HTTP send (we're in a sync context inside pb.suspend)
    let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
    let body = serde_json::json!({
        "chat_id": chat_id,
        "text": msg,
        "parse_mode": "HTML",
        "disable_web_page_preview": true,
        "disable_notification": silent,
    });

    // Must run in a separate thread because reqwest::blocking panics inside tokio runtime.
    // We .join() the thread to ensure the message is actually sent before continuing.
    let handle = std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build();
        match client {
            Ok(client) => {
                match client.post(&url).json(&body).send() {
                    Ok(resp) => {
                        if !resp.status().is_success() {
                            eprintln!("[!] Telegram alert failed: HTTP {}", resp.status());
                        }
                        true
                    }
                    Err(e) => {
                        eprintln!("[!] Telegram alert request failed: {e}");
                        false
                    }
                }
            }
            Err(e) => {
                eprintln!("[!] Failed to build Telegram HTTP client: {e}");
                false
            }
        }
    });

    match handle.join() {
        Ok(true) => tracing::info!("Telegram alert sent ({} secrets)", secrets.len()),
        Ok(false) => tracing::warn!("Telegram alert failed"),
        Err(_) => tracing::warn!("Telegram alert thread panicked"),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}
