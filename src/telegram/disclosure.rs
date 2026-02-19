

use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use super::api::TelegramClient;
use super::types::{BotInfo, ChatInfo, SendResult};
use crate::cli::ExposeArgs;
use crate::config::AppConfig;
use crate::tui;

/// Default disclosure message sent via exposed bots.
pub const DEFAULT_MESSAGE: &str = "\
⚠️ <b>SECURITY ALERT — Bot Token Exposed</b>\n\
\n\
This bot's API token has been found <b>exposed in publicly accessible code</b>.\n\
\n\
Anyone with this token can:\n\
  • Read and send messages as this bot\n\
  • Access all groups/channels this bot belongs to\n\
  • Retrieve files and user information\n\
\n\
🔒 <b>Action Required:</b>\n\
  1. Go to @BotFather\n\
  2. Send /revoke\n\
  3. Select this bot and generate a new token\n\
  4. Update your code with the new token\n\
\n\
<i>This message was sent using the exposed token itself as proof of compromise.</i>\n\
<i>This is a responsible disclosure — no malicious action was taken.</i>";

/// Run the interactive expose flow (port of Python's exposer.py).
pub async fn run_expose(pool: &SqlitePool, config: &AppConfig, args: ExposeArgs) -> Result<()> {
    let proxy = args
        .proxy
        .as_deref()
        .or(config.proxy.url.as_deref());

    let client = TelegramClient::new(proxy, 20)?;

    // ── Load tokens ──
    let token_pairs = load_tokens(&args, pool).await?;
    if token_pairs.is_empty() {
        println!("{}", style("No tokens found. Add tokens via --tokens file or 'tokens import'.").red());
        return Ok(());
    }

    println!(
        "\n{} Loaded {} unique token(s)",
        style("✓").green(),
        style(token_pairs.len()).green().bold(),
    );

    // ── Get disclosure message ──
    let message = load_message(&args, config)?;

    // ── Phase 1: Validate tokens ──
    println!(
        "\n{}",
        style("Phase 1: Validating tokens…").cyan().bold()
    );

    let mut valid_bots: Vec<BotInfo> = Vec::new();
    let mut invalid_count = 0;

    let pb = indicatif::ProgressBar::new(token_pairs.len() as u64);
    pb.set_style(indicatif::ProgressStyle::with_template(
        "  {spinner:.green} Validating {pos}/{len}...",
    ).unwrap());

    for (token, source) in &token_pairs {
        match client.validate_token(token, source).await? {
            Some(bot) => valid_bots.push(bot),
            None => invalid_count += 1,
        }
        pb.inc(1);
    }
    pb.finish_and_clear();

    if valid_bots.is_empty() {
        println!("{}", style("No valid tokens found. Nothing to do.").red());
        return Ok(());
    }

    tui::tables::show_validation_results(&valid_bots, invalid_count);

    // ── Phase 2: Discover chats ──
    println!(
        "\n{}",
        style("Phase 2: Discovering chats…").cyan().bold()
    );

    let mut bots_chats: Vec<(BotInfo, Vec<ChatInfo>)> = Vec::new();

    let pb2 = indicatif::ProgressBar::new(valid_bots.len() as u64);
    pb2.set_style(indicatif::ProgressStyle::with_template(
        "  {spinner:.green} Discovering chats {pos}/{len}...",
    ).unwrap());

    for bot in &valid_bots {
        let mut chats = client.discover_chats(&bot.token).await?;

        // Add manually specified chat IDs
        for &cid in &args.chat_ids {
            if !chats.iter().any(|c| c.chat_id == cid) {
                let info = client.get_chat_info(&bot.token, cid).await?;
                chats.push(info);
            }
        }

        bots_chats.push((bot.clone(), chats));
        pb2.inc(1);
    }
    pb2.finish_and_clear();

    tui::tables::show_discovery_results(&bots_chats);

    // Filter out bots with no chats
    let bots_with_chats: Vec<_> = bots_chats.into_iter().filter(|(_, c)| !c.is_empty()).collect();

    if bots_with_chats.is_empty() {
        println!(
            "\n{}",
            style("No chats discovered for any bot. Try adding --chat-ids manually.").yellow()
        );
        return Ok(());
    }

    // ── Dry run check ──
    if args.dry_run {
        println!(
            "\n{}",
            style("DRY RUN — would send to the chats above. No messages sent.").yellow()
        );
        return Ok(());
    }

    // ── Confirmation ──
    let total_chats: usize = bots_with_chats.iter().map(|(_, c)| c.len()).sum();
    if !tui::prompts::confirm_send(bots_with_chats.len(), total_chats)? {
        println!("{}", style("Aborted — no messages sent.").yellow());
        return Ok(());
    }

    // ── Phase 3: Send loop ──
    let interval = tui::parse_interval(&args.interval);
    let repeat = args.repeat;
    let infinite = repeat == 0;

    let mut round_num = 0u32;

    loop {
        round_num += 1;
        if !infinite && round_num > repeat {
            break;
        }

        let round_label = if infinite {
            format!("Sending round {round_num}")
        } else {
            format!("Sending round {round_num}/{repeat}")
        };
        println!("\n{}", style(format!("── {round_label} ──")).cyan().bold());

        let mut all_results: Vec<SendResult> = Vec::new();

        for (bot, chats) in &bots_with_chats {
            println!("  {} Sending as {}…", style("→").cyan(), bot.display());
            let results = client.send_to_all_chats(&bot.token, chats, &message).await?;

            for r in &results {
                let status = if r.success {
                    style("✓").green().to_string()
                } else {
                    style("✗").red().to_string()
                };
                let chat_name = if r.chat.title.is_empty() {
                    r.chat.chat_id.to_string()
                } else {
                    r.chat.title.clone()
                };

                if r.success {
                    println!("    {status} {chat_name}");
                } else {
                    println!("    {status} {chat_name} — {}", r.error);
                }

                // Record in DB
                let _ = crate::db::queries::insert_notification(
                    pool,
                    0, // We'd need the secret_id here — simplified for now
                    "telegram",
                    &r.chat.chat_id.to_string(),
                    r.success,
                    &r.error,
                    &r.message_id.to_string(),
                )
                .await;
            }

            all_results.extend(results);
        }

        tui::tables::show_send_results(&all_results);

        // Wait for next round
        if (infinite || round_num < repeat) && interval > 0 {
            println!(
                "\n{}",
                style(format!("Next send in {interval}s (Ctrl+C to stop)…")).dim()
            );
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        }
    }

    println!(
        "\n{}",
        style("Done. Check secret-exposer.log for full details.").cyan().bold()
    );

    Ok(())
}

/// Load tokens from file or database.
async fn load_tokens(args: &ExposeArgs, pool: &SqlitePool) -> Result<Vec<(String, String)>> {
    let mut tokens = Vec::new();

    // From file
    if let Some(ref path) = args.tokens {
        let content = std::fs::read_to_string(path)?;
        let mut seen = std::collections::HashSet::new();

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
                    "  {} Skipping invalid token: {}...",
                    style("⚠").yellow(),
                    &token[..token.len().min(20)]
                );
                continue;
            }

            if seen.insert(token.to_string()) {
                tokens.push((token.to_string(), source.to_string()));
            }
        }
    }

    // From database (telegram tokens with stored values)
    let db_tokens = crate::db::queries::get_telegram_tokens(pool).await?;
    for row in db_tokens {
        if let Some(val) = row.secret_value {
            if !tokens.iter().any(|(t, _)| *t == val) {
                let source = row.source_repo.unwrap_or_default();
                tokens.push((val, source));
            }
        }
    }

    Ok(tokens)
}

/// Load the disclosure message from file or use default.
fn load_message(args: &ExposeArgs, config: &AppConfig) -> Result<String> {
    // CLI flag takes priority
    if let Some(ref path) = args.message {
        return Ok(std::fs::read_to_string(path)?);
    }

    // Config file setting
    if let Some(ref path) = config.telegram.default_message_file {
        if path.exists() {
            return Ok(std::fs::read_to_string(path)?);
        }
    }

    Ok(DEFAULT_MESSAGE.to_string())
}
