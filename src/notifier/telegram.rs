use anyhow::Result;
use console::style;
use sqlx::SqlitePool;

use crate::db::models::SecretRow;
use crate::telegram::api::TelegramClient;
use crate::telegram::disclosure::DEFAULT_MESSAGE;

/// Send a Telegram disclosure message using the exposed bot token itself.
pub async fn notify_via_telegram(
    pool: &SqlitePool,
    secret: &SecretRow,
    token: &str,
) -> Result<bool> {
    // Check if we've already notified via telegram
    if crate::db::queries::has_been_notified(pool, secret.id, "telegram").await? {
        tracing::debug!("Already notified secret {} via telegram", secret.id);
        return Ok(false);
    }

    let client = TelegramClient::new(None, 20)?;

    // Validate the token first
    let bot = match client.validate_token(token, "").await? {
        Some(b) => b,
        None => {
            tracing::warn!("Token for secret {} is no longer valid", secret.id);
            crate::db::queries::update_secret_status(pool, secret.id, "revoked").await?;
            return Ok(false);
        }
    };

    // Discover chats
    let chats = client.discover_chats(token).await?;
    if chats.is_empty() {
        tracing::info!("No chats for bot {} — cannot notify", bot.display());
        return Ok(false);
    }

    // Store discovered chats
    for chat in &chats {
        let _ = crate::db::queries::upsert_chat(
            pool,
            secret.id,
            chat.chat_id,
            &chat.title,
            &chat.chat_type,
            &chat.username,
            chat.member_count,
            &chat.description,
        )
        .await;
    }

    // Send disclosure to all chats
    let results = client.send_to_all_chats(token, &chats, DEFAULT_MESSAGE).await?;
    let mut any_success = false;

    for r in &results {
        let status_icon = if r.success {
            style("✓").green()
        } else {
            style("✗").red()
        };

        println!(
            "    {status_icon} [TG] {} → {}",
            bot.display(),
            if r.chat.title.is_empty() {
                r.chat.chat_id.to_string()
            } else {
                r.chat.title.clone()
            }
        );

        crate::db::queries::insert_notification(
            pool,
            secret.id,
            "telegram",
            &r.chat.chat_id.to_string(),
            r.success,
            &r.error,
            &r.message_id.to_string(),
        )
        .await?;

        if r.success {
            any_success = true;
        }
    }

    Ok(any_success)
}
