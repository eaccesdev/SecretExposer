use std::collections::HashMap;

use anyhow::{Context, Result};
use console::style;
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::scanner::patterns;
use crate::scanner::types::{FoundSecret, SecretType};

/// Send a rich HTML scan report to the private monitoring Telegram group.
pub async fn send_scan_report(
    _pool: &SqlitePool,
    config: &AppConfig,
    secrets: &[FoundSecret],
    new_count: usize,
    scan_source: &str,
) -> Result<()> {
    let mon = &config.monitoring;
    let bot_token = mon.bot_token.as_deref().unwrap();
    let chat_id = mon.chat_id.unwrap();

    // Filter by minimum severity
    let filtered: Vec<&FoundSecret> = secrets
        .iter()
        .filter(|s| s.secret_type.severity() >= mon.min_severity)
        .collect();

    if filtered.is_empty() {
        tracing::debug!("No secrets meet min_severity={} threshold", mon.min_severity);
        return Ok(());
    }

    // Build message(s) — Telegram has a 4096 char limit, so we may need to split
    let messages = build_report_messages(
        &filtered,
        new_count,
        scan_source,
        mon.include_context,
        mon.include_raw_value,
    );

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    for (i, msg) in messages.iter().enumerate() {
        let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);

        let resp = client
            .post(&url)
            .json(&serde_json::json!({
                "chat_id": chat_id,
                "text": msg,
                "parse_mode": "HTML",
                "disable_web_page_preview": true,
                "disable_notification": mon.silent,
            }))
            .send()
            .await
            .context("Failed to send monitoring message")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();

            // If HTML parse fails, retry with plain text
            if body.contains("can't parse entities") {
                tracing::warn!("HTML parse failed, retrying as plain text");
                let plain = strip_html_tags(msg);
                let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
                client
                    .post(&url)
                    .json(&serde_json::json!({
                        "chat_id": chat_id,
                        "text": plain,
                        "disable_web_page_preview": true,
                        "disable_notification": mon.silent,
                    }))
                    .send()
                    .await?;
            } else {
                tracing::error!("Monitoring send failed ({}): {}", status, body);
            }
        }

        // Rate limit between messages
        if i < messages.len() - 1 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    println!(
        "  {} Sent {} monitoring alert(s) to Telegram",
        style("📡").cyan(),
        style(messages.len()).green().bold(),
    );

    Ok(())
}

/// Build one or more rich HTML messages from the findings.
/// Splits into multiple messages if content exceeds Telegram's 4096 character limit.
fn build_report_messages(
    secrets: &[&FoundSecret],
    new_count: usize,
    scan_source: &str,
    include_context: bool,
    include_raw_value: bool,
) -> Vec<String> {
    let mut messages = Vec::new();

    // ── Header message ──
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC");

    let header = format!(
        "\
{siren} <b>SECRET EXPOSER — Scan Report</b> {siren}

{clock} <b>Time:</b> {time}
{mag} <b>Source:</b> {source}
{chart} <b>Total Found:</b> {total}  |  <b>New:</b> {new}

{bar}",
        siren = "\u{1f6a8}",
        clock = "\u{1f552}",
        mag = "\u{1f50d}",
        chart = "\u{1f4ca}",
        time = now,
        source = html_escape(scan_source),
        total = secrets.len(),
        new = new_count,
        bar = "\u{2500}".repeat(28),
    );

    // ── Group by type for summary ──
    let mut type_counts: HashMap<&str, usize> = HashMap::new();
    for s in secrets {
        *type_counts.entry(s.secret_type.as_str()).or_default() += 1;
    }

    let mut summary_lines = Vec::new();
    let mut sorted_types: Vec<_> = type_counts.iter().collect();
    sorted_types.sort_by(|a, b| b.1.cmp(a.1));

    for (type_str, count) in &sorted_types {
        // Find the first secret of this type to get emoji
        let emoji = secrets
            .iter()
            .find(|s| s.secret_type.as_str() == **type_str)
            .map(|s| s.secret_type.emoji())
            .unwrap_or("\u{1f511}");

        let display = secrets
            .iter()
            .find(|s| s.secret_type.as_str() == **type_str)
            .map(|s| s.secret_type.display_name())
            .unwrap_or(type_str);

        summary_lines.push(format!("  {} <b>{}</b>: {}", emoji, html_escape(display), count));
    }

    let summary = summary_lines.join("\n");
    let first_msg = format!("{}\n\n<b>Breakdown:</b>\n{}", header, summary);

    messages.push(first_msg);

    // ── Individual secret details ──
    let mut current_msg = String::new();
    let detail_header = format!(
        "\n{} <b>Secret Details:</b>\n{}",
        "\u{1f4cb}",
        "\u{2500}".repeat(28),
    );
    current_msg.push_str(&detail_header);

    for (i, secret) in secrets.iter().enumerate() {
        let entry = format_secret_entry(secret, i + 1, include_context, include_raw_value);

        // Check if adding this entry would bust the limit
        if current_msg.len() + entry.len() > 3900 {
            messages.push(current_msg.clone());
            current_msg.clear();
            current_msg.push_str(&format!(
                "{} <b>Secret Details (cont.):</b>\n",
                "\u{1f4cb}"
            ));
        }

        current_msg.push_str(&entry);
    }

    if !current_msg.trim().is_empty() {
        // Footer
        current_msg.push_str(&format!(
            "\n{}\n{} <i>SecretExposer v0.1 — Responsible Disclosure Tool</i>",
            "\u{2500}".repeat(28),
            "\u{1f6e1}",
        ));
        messages.push(current_msg);
    }

    messages
}

/// Format a single secret entry as rich HTML.
fn format_secret_entry(
    secret: &FoundSecret,
    index: usize,
    include_context: bool,
    include_raw_value: bool,
) -> String {
    let severity = secret.secret_type.severity();
    let severity_bar = match severity {
        5 => "\u{1f534}\u{1f534}\u{1f534}\u{1f534}\u{1f534}",        // 🔴🔴🔴🔴🔴
        4 => "\u{1f7e0}\u{1f7e0}\u{1f7e0}\u{1f7e0}\u{26aa}",        // 🟠🟠🟠🟠⚪
        3 => "\u{1f7e1}\u{1f7e1}\u{1f7e1}\u{26aa}\u{26aa}",         // 🟡🟡🟡⚪⚪
        2 => "\u{1f535}\u{1f535}\u{26aa}\u{26aa}\u{26aa}",           // 🔵🔵⚪⚪⚪
        _ => "\u{26aa}\u{26aa}\u{26aa}\u{26aa}\u{26aa}",             // ⚪⚪⚪⚪⚪
    };

    let severity_label = match severity {
        5 => "CRITICAL",
        4 => "HIGH",
        3 => "MEDIUM",
        2 => "LOW",
        _ => "INFO",
    };

    let mut entry = format!(
        "\n\n<b>#{index}</b> {emoji} <b>{type_name}</b>\n{severity_bar} <code>{severity_label}</code>",
        index = index,
        emoji = secret.secret_type.emoji(),
        type_name = html_escape(secret.secret_type.display_name()),
        severity_bar = severity_bar,
        severity_label = severity_label,
    );

    // Source location
    let source = secret.source_display();
    if !source.is_empty() && source != "unknown" {
        entry.push_str(&format!("\n{} <b>Source:</b> ", "\u{1f4c1}"));

        // If it's a GitHub URL, make it clickable
        if source.starts_with("http") {
            entry.push_str(&format!(
                "<a href=\"{}\">{}</a>",
                html_escape(&source),
                html_escape(&truncate(&source, 60)),
            ));
        } else {
            entry.push_str(&format!("<code>{}</code>", html_escape(&truncate(&source, 80))));
        }
    }

    // Repo info
    if let Some(ref repo) = secret.source_repo {
        entry.push_str(&format!(
            "\n{} <b>Repo:</b> <a href=\"https://github.com/{}\">{}</a>",
            "\u{1f4e6}",
            html_escape(repo),
            html_escape(repo),
        ));
    }

    // Secret value
    let hash = patterns::hash_secret(&secret.value);
    if include_raw_value {
        // Show full raw value when configured for private monitoring
        entry.push_str(&format!(
            "\n{} <b>Value:</b> <code>{}</code>",
            "\u{1f511}",
            html_escape(&secret.value),
        ));
    } else {
        // Redacted display for non-private channels
        let redacted = secret.redacted_value();
        entry.push_str(&format!(
            "\n{} <b>Value:</b> <code>{}</code>",
            "\u{1f511}",
            html_escape(&redacted),
        ));
    }

    entry.push_str(&format!(
        "\n{} <b>Hash:</b> <code>{}</code>",
        "\u{1f4be}",
        &hash[..16],
    ));

    // Context snippet
    if include_context {
        if let Some(ref ctx) = secret.context {
            let trimmed = truncate(ctx, 300);
            if !trimmed.is_empty() {
                entry.push_str(&format!(
                    "\n\n<pre>{}</pre>",
                    html_escape(&trimmed),
                ));
            }
        }
    }

    entry
}

/// Escape HTML special characters.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Strip HTML tags for plain-text fallback.
fn strip_html_tags(s: &str) -> String {
    let tag_re = regex::Regex::new(r"<[^>]+>").unwrap();
    tag_re.replace_all(s, "").to_string()
}

/// Truncate a string to max len, adding "…" if truncated.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

/// Send a simple status update (e.g. "scan started", "scan complete").
pub async fn send_status_update(config: &AppConfig, message: &str) -> Result<()> {
    let mon = &config.monitoring;
    if !mon.is_active() {
        return Ok(());
    }

    let bot_token = mon.bot_token.as_deref().unwrap();
    let chat_id = mon.chat_id.unwrap();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
    client
        .post(&url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
            "disable_notification": mon.silent,
        }))
        .send()
        .await?;

    Ok(())
}

/// Send a periodic heartbeat/summary message.
pub async fn send_heartbeat(
    config: &AppConfig,
    total_secrets: u64,
    total_notifications: u64,
    uptime_hours: f64,
) -> Result<()> {
    let msg = format!(
        "\
{heartbeat} <b>SecretExposer Heartbeat</b>

{chart} <b>Total Secrets Found:</b> {total_secrets}
{bell} <b>Notifications Sent:</b> {total_notifications}
{clock} <b>Uptime:</b> {uptime:.1}h
{check} <b>Status:</b> Running

<i>{time}</i>",
        heartbeat = "\u{1f49a}",
        chart = "\u{1f4ca}",
        bell = "\u{1f514}",
        clock = "\u{1f552}",
        check = "\u{2705}",
        total_secrets = total_secrets,
        total_notifications = total_notifications,
        uptime = uptime_hours,
        time = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
    );

    send_status_update(config, &msg).await
}
