use comfy_table::{presets, Table};
use console::style;

use crate::telegram::types::{BotInfo, ChatInfo, SendResult};

/// Show the token validation results table.
pub fn show_validation_results(valid_bots: &[BotInfo], invalid_count: usize) {
    let mut table = Table::new();
    table.load_preset(presets::UTF8_FULL);
    table.set_header(vec!["#", "Bot", "Username", "Bot ID", "Source"]);

    for (i, bot) in valid_bots.iter().enumerate() {
        let source = if bot.source.is_empty() {
            "—".to_string()
        } else if bot.source.len() > 40 {
            format!("{}…", &bot.source[..39])
        } else {
            bot.source.clone()
        };

        table.add_row(vec![
            (i + 1).to_string(),
            bot.first_name.clone(),
            format!("@{}", bot.username),
            bot.bot_id.to_string(),
            source,
        ]);
    }

    println!("\n{table}");

    if invalid_count > 0 {
        println!(
            "  {} {} token(s) invalid/revoked — skipped",
            style("⚠").red(),
            invalid_count,
        );
    }
}

/// Show discovered chats for each bot.
pub fn show_discovery_results(bots_chats: &[(BotInfo, Vec<ChatInfo>)]) {
    for (bot, chats) in bots_chats {
        if chats.is_empty() {
            println!(
                "  {} No chats discovered for {} (no recent activity)",
                style("ℹ").dim(),
                bot.display(),
            );
            continue;
        }

        let mut table = Table::new();
        table.load_preset(presets::UTF8_FULL);
        table.set_header(vec!["Chat ID", "Title / Name", "Type", "Members"]);

        for chat in chats {
            let title = if chat.title.is_empty() {
                "—".to_string()
            } else {
                chat.title.clone()
            };

            table.add_row(vec![
                chat.chat_id.to_string(),
                title,
                chat.chat_type.clone(),
                if chat.member_count > 0 {
                    chat.member_count.to_string()
                } else {
                    "—".into()
                },
            ]);
        }

        println!(
            "\n  {} Chats for {}:",
            style("►").cyan(),
            style(bot.display()).cyan().bold(),
        );
        println!("{table}");
    }
}

/// Show the final send results summary.
pub fn show_send_results(all_results: &[SendResult]) {
    let success_count = all_results.iter().filter(|r| r.success).count();
    let fail_count = all_results.len() - success_count;

    println!(
        "\n  {} Disclosure Complete",
        style("═══").cyan(),
    );
    println!(
        "    Sent successfully: {}",
        style(success_count).green().bold(),
    );
    println!(
        "    Failed to send:   {}",
        style(fail_count).red().bold(),
    );
    println!("    Total attempts:   {}", all_results.len());

    // Show failed sends detail
    let failed: Vec<_> = all_results.iter().filter(|r| !r.success).collect();
    if !failed.is_empty() {
        let mut table = Table::new();
        table.load_preset(presets::UTF8_FULL);
        table.set_header(vec!["Chat ID", "Chat", "Error"]);

        for r in &failed {
            table.add_row(vec![
                r.chat.chat_id.to_string(),
                if r.chat.title.is_empty() {
                    r.chat.chat_id.to_string()
                } else {
                    r.chat.title.clone()
                },
                r.error.clone(),
            ]);
        }

        println!("\n  {} Failed Sends:", style("✗").red());
        println!("{table}");
    }
}
