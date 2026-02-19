use anyhow::Result;
use comfy_table::{presets, Table};
use console::style;
use sqlx::SqlitePool;

use crate::cli::{SecretTypeFilter, TokensArgs, TokensCommand};
use crate::scanner::patterns::hash_secret;
use super::queries;

pub async fn run_tokens(pool: &SqlitePool, args: TokensArgs) -> Result<()> {
    match args.command {
        TokensCommand::List { secret_type, status } => {
            let type_filter = secret_type.as_db_filter();

            let rows = queries::list_secrets(pool, type_filter, status.as_deref()).await?;

            if rows.is_empty() {
                println!("{}", style("No tokens found.").yellow());
                return Ok(());
            }

            let mut table = Table::new();
            table.load_preset(presets::UTF8_FULL);
            table.set_header(vec!["ID", "Type", "Hash (first 12)", "Source", "Status", "First Seen"]);

            for row in &rows {
                table.add_row(vec![
                    row.id.to_string(),
                    row.secret_type.clone(),
                    row.secret_hash.chars().take(12).collect::<String>(),
                    row.source_repo.clone().unwrap_or_else(|| "—".into()),
                    row.status.clone(),
                    row.first_seen_at.clone(),
                ]);
            }

            println!("{table}");
            println!(
                "\n{} token(s) total",
                style(rows.len()).green().bold()
            );
        }

        TokensCommand::Import { file } => {
            let content = std::fs::read_to_string(&file)?;
            let mut imported = 0u64;
            let mut skipped = 0u64;

            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }

                let parts: Vec<&str> = line.splitn(2, '|').collect();
                let token = parts[0].trim();
                let source = parts.get(1).map(|s| s.trim()).unwrap_or("");

                if !token.contains(':') || token.len() < 30 {
                    println!(
                        "{} Skipping invalid token: {}...",
                        style("⚠").yellow(),
                        &token[..token.len().min(20)]
                    );
                    skipped += 1;
                    continue;
                }

                let hash = hash_secret(token);
                let _id = queries::upsert_secret(
                    pool,
                    "telegram",
                    &hash,
                    Some(token),
                    None,
                    None,
                    None,
                    None,
                    if source.is_empty() { None } else { Some(source) },
                )
                .await?;
                imported += 1;
            }

            println!(
                "{} Imported {} token(s), {} skipped",
                style("✓").green(),
                style(imported).green().bold(),
                style(skipped).yellow(),
            );
        }

        TokensCommand::Export { secret_type } => {
            let type_filter = secret_type.as_db_filter();

            let rows = queries::list_secrets(pool, type_filter, None).await?;
            for row in &rows {
                if let Some(ref val) = row.secret_value {
                    let source_part = row
                        .source_repo
                        .as_deref()
                        .map(|s| format!(" | {s}"))
                        .unwrap_or_default();
                    println!("{val}{source_part}");
                } else {
                    // For non-telegram secrets, print the hash
                    println!("# [{}] hash={}", row.secret_type, row.secret_hash);
                }
            }
        }

        TokensCommand::Prune => {
            let deleted = queries::delete_secrets_by_status(pool, "revoked").await?;
            println!(
                "{} Pruned {} revoked token(s)",
                style("✓").green(),
                style(deleted).green().bold(),
            );
        }
    }

    Ok(())
}
