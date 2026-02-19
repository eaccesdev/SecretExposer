use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::cli::ReportArgs;
use crate::db::queries;

pub async fn generate(pool: &SqlitePool, args: &ReportArgs) -> Result<()> {
    let secrets = queries::list_secrets(pool, None, None).await?;
    let notifications = queries::get_all_notifications(pool).await?;

    let active = secrets.iter().filter(|s| s.status == "active").count();
    let notified = secrets.iter().filter(|s| s.status == "notified").count();
    let revoked = secrets.iter().filter(|s| s.status == "revoked").count();
    let total_notifs = notifications.len();
    let success_notifs = notifications.iter().filter(|n| n.success > 0).count();

    // Generate self-contained HTML
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecretExposer Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
               background: #0d1117; color: #c9d1d9; padding: 2rem; }}
        h1 {{ color: #58a6ff; margin-bottom: 0.5rem; }}
        h2 {{ color: #8b949e; margin: 1.5rem 0 0.5rem; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                    gap: 1rem; margin: 1rem 0; }}
        .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
                 padding: 1rem; text-align: center; }}
        .card .number {{ font-size: 2rem; font-weight: bold; }}
        .card .label {{ color: #8b949e; font-size: 0.9rem; }}
        .green {{ color: #3fb950; }}
        .red {{ color: #f85149; }}
        .yellow {{ color: #d29922; }}
        .blue {{ color: #58a6ff; }}
        table {{ width: 100%; border-collapse: collapse; margin: 0.5rem 0; }}
        th {{ background: #161b22; color: #58a6ff; padding: 0.5rem; text-align: left;
              border-bottom: 2px solid #30363d; }}
        td {{ padding: 0.5rem; border-bottom: 1px solid #21262d; }}
        tr:hover {{ background: #161b22; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px;
                  font-size: 0.8rem; font-weight: bold; }}
        .badge-active {{ background: #f8514920; color: #f85149; }}
        .badge-notified {{ background: #3fb95020; color: #3fb950; }}
        .badge-revoked {{ background: #8b949e20; color: #8b949e; }}
        .timestamp {{ color: #8b949e; font-size: 0.85rem; }}
        footer {{ margin-top: 2rem; color: #484f58; text-align: center; font-size: 0.85rem; }}
    </style>
</head>
<body>
    <h1>🔒 SecretExposer Report</h1>
    <p class="timestamp">Generated: {generated_at}</p>

    <div class="summary">
        <div class="card">
            <div class="number blue">{total}</div>
            <div class="label">Total Secrets</div>
        </div>
        <div class="card">
            <div class="number red">{active}</div>
            <div class="label">Active (Unresolved)</div>
        </div>
        <div class="card">
            <div class="number green">{notified}</div>
            <div class="label">Owners Notified</div>
        </div>
        <div class="card">
            <div class="number yellow">{revoked}</div>
            <div class="label">Revoked</div>
        </div>
        <div class="card">
            <div class="number blue">{total_notifs}</div>
            <div class="label">Notifications Sent</div>
        </div>
        <div class="card">
            <div class="number green">{success_notifs}</div>
            <div class="label">Successful</div>
        </div>
    </div>

    <h2>Discovered Secrets</h2>
    <table>
        <thead>
            <tr><th>ID</th><th>Type</th><th>Hash (12)</th><th>Source Repo</th><th>File</th><th>Status</th><th>First Seen</th></tr>
        </thead>
        <tbody>
            {secret_rows}
        </tbody>
    </table>

    <h2>Notifications</h2>
    <table>
        <thead>
            <tr><th>Secret ID</th><th>Channel</th><th>Target</th><th>Sent At</th><th>Success</th></tr>
        </thead>
        <tbody>
            {notification_rows}
        </tbody>
    </table>

    <footer>
        SecretExposer — Responsible Disclosure Tool
    </footer>
</body>
</html>"#,
        generated_at = chrono::Utc::now().to_rfc3339(),
        total = secrets.len(),
        active = active,
        notified = notified,
        revoked = revoked,
        total_notifs = total_notifs,
        success_notifs = success_notifs,
        secret_rows = secrets
            .iter()
            .map(|s| {
                let badge_class = match s.status.as_str() {
                    "active" => "badge-active",
                    "notified" => "badge-notified",
                    "revoked" => "badge-revoked",
                    _ => "badge-active",
                };
                format!(
                    "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td class=\"timestamp\">{}</td></tr>",
                    s.id,
                    s.secret_type,
                    &s.secret_hash[..s.secret_hash.len().min(12)],
                    s.source_repo.as_deref().unwrap_or("—"),
                    s.source_file.as_deref().unwrap_or("—"),
                    badge_class,
                    s.status,
                    s.first_seen_at,
                )
            })
            .collect::<Vec<_>>()
            .join("\n            "),
        notification_rows = notifications
            .iter()
            .map(|n| {
                let success_icon = if n.success > 0 { "✓" } else { "✗" };
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"timestamp\">{}</td><td>{}</td></tr>",
                    n.secret_id,
                    n.channel,
                    html_escape(&n.target),
                    n.sent_at,
                    success_icon,
                )
            })
            .collect::<Vec<_>>()
            .join("\n            "),
    );

    std::fs::write(&args.output, &html)?;

    println!(
        "{} HTML report written to {}",
        style("✓").green(),
        style(args.output.display()).cyan(),
    );

    Ok(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
