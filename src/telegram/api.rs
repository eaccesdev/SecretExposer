use std::collections::HashSet;
use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;

use super::types::{BotInfo, ChatInfo, SendResult};

/// Telegram Bot API response wrapper
#[derive(Debug, Deserialize)]
struct ApiResponse<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<i64>,
    description: Option<String>,
    parameters: Option<ApiParameters>,
}

#[derive(Debug, Deserialize)]
struct ApiParameters {
    retry_after: Option<u64>,
}

/// Async Telegram Bot API client with retry and rate-limit handling.
pub struct TelegramClient {
    http: reqwest::Client,
    max_retries: u32,
}

impl TelegramClient {
    pub fn new(proxy_url: Option<&str>, timeout_secs: u64) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("SecretExposer/0.1");

        if let Some(proxy) = proxy_url {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }

        let http = builder.build()?;

        Ok(Self {
            http,
            max_retries: 3,
        })
    }

    /// Make a Telegram Bot API call. Returns (ok, result_json).
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        method: &str,
        params: Option<&serde_json::Value>,
    ) -> Result<(bool, Option<T>, String)> {
        let url = format!("https://api.telegram.org/bot{token}/{method}");

        for attempt in 1..=self.max_retries {
            let resp = if let Some(data) = params {
                self.http.post(&url).json(data).send().await
            } else {
                self.http.get(&url).send().await
            };

            match resp {
                Ok(response) => {
                    let body: ApiResponse<T> = match response.json().await {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::debug!("[{method}] JSON parse error: {e} (attempt {attempt})");
                            if attempt < self.max_retries {
                                tokio::time::sleep(backoff(attempt)).await;
                                continue;
                            }
                            return Ok((false, None, format!("JSON parse error: {e}")));
                        }
                    };

                    if body.ok {
                        return Ok((true, body.result, String::new()));
                    }

                    let error_code = body.error_code.unwrap_or(0);
                    let description = body.description.unwrap_or_else(|| "Unknown error".into());

                    // Rate limited — back off
                    if error_code == 429 {
                        let retry_after = body
                            .parameters
                            .as_ref()
                            .and_then(|p| p.retry_after)
                            .unwrap_or(5);
                        tracing::warn!("Rate limited on {method}, waiting {retry_after}s");
                        tokio::time::sleep(Duration::from_secs(retry_after + 1)).await;
                        continue;
                    }

                    // Non-retryable errors
                    if [400, 401, 403, 404].contains(&error_code) {
                        return Ok((false, None, format!("[{error_code}] {description}")));
                    }

                    // Other errors — retry
                    tracing::debug!("[{method}] Error {error_code}: {description} (attempt {attempt})");
                }
                Err(e) => {
                    tracing::debug!("[{method}] Request error: {e} (attempt {attempt})");
                }
            }

            if attempt < self.max_retries {
                tokio::time::sleep(backoff(attempt)).await;
            }
        }

        Ok((false, None, "Max retries exceeded".into()))
    }

    /// Validate a token via getMe.
    pub async fn validate_token(&self, token: &str, source: &str) -> Result<Option<BotInfo>> {
        #[derive(Deserialize)]
        struct GetMeResult {
            id: i64,
            username: Option<String>,
            first_name: Option<String>,
        }

        let (ok, result, error): (bool, Option<GetMeResult>, String) =
            self.call(token, "getMe", None).await?;

        if !ok || result.is_none() {
            tracing::warn!("Token invalid/revoked: {}... — {error}", &token[..token.len().min(15)]);
            return Ok(None);
        }

        let me = result.unwrap();
        let bot = BotInfo {
            token: token.to_string(),
            bot_id: me.id,
            username: me.username.unwrap_or_else(|| "unknown".into()),
            first_name: me.first_name.unwrap_or_else(|| "Unknown Bot".into()),
            source: source.to_string(),
        };

        tracing::info!("Token valid: {} (ID: {})", bot.display(), bot.bot_id);
        Ok(Some(bot))
    }

    /// Discover chats via getUpdates.
    pub async fn discover_chats(&self, token: &str) -> Result<Vec<ChatInfo>> {
        let params = serde_json::json!({
            "limit": 100,
            "timeout": 0,
            "allowed_updates": ["message", "my_chat_member", "chat_member", "channel_post"]
        });

        let (ok, result, _): (bool, Option<Vec<serde_json::Value>>, String) =
            self.call(token, "getUpdates", Some(&params)).await?;

        if !ok {
            return Ok(vec![]);
        }

        let updates = result.unwrap_or_default();
        let mut chat_ids = HashSet::new();

        for update in &updates {
            // Extract chat IDs from various update types
            for key in &["message", "channel_post"] {
                if let Some(chat) = update.get(key).and_then(|m| m.get("chat")) {
                    if let Some(id) = chat.get("id").and_then(|v| v.as_i64()) {
                        chat_ids.insert(id);
                    }
                }
            }

            for key in &["my_chat_member", "chat_member"] {
                if let Some(chat) = update.get(key).and_then(|m| m.get("chat")) {
                    if let Some(id) = chat.get("id").and_then(|v| v.as_i64()) {
                        chat_ids.insert(id);
                    }
                }
            }
        }

        if chat_ids.is_empty() {
            tracing::info!("No chats discovered for {}...", &token[..token.len().min(15)]);
            return Ok(vec![]);
        }

        // Get detailed info for each chat
        let mut chats = Vec::new();
        for cid in &chat_ids {
            let info = self.get_chat_info(token, *cid).await?;
            chats.push(info);
        }

        tracing::info!("Discovered {} chats for {}...", chats.len(), &token[..token.len().min(15)]);
        Ok(chats)
    }

    /// Get chat details via getChat.
    pub async fn get_chat_info(&self, token: &str, chat_id: i64) -> Result<ChatInfo> {
        let params = serde_json::json!({ "chat_id": chat_id });

        let (ok, result, _): (bool, Option<serde_json::Value>, String) =
            self.call(token, "getChat", Some(&params)).await?;

        let mut info = if ok && result.is_some() {
            let r = result.unwrap();
            ChatInfo {
                chat_id,
                title: r
                    .get("title")
                    .or_else(|| r.get("first_name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                chat_type: r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                username: r
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                member_count: 0,
                description: r
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }
        } else {
            ChatInfo {
                chat_id,
                title: chat_id.to_string(),
                chat_type: "unknown".into(),
                username: String::new(),
                member_count: 0,
                description: String::new(),
            }
        };

        // Try to get member count
        let count_params = serde_json::json!({ "chat_id": chat_id });
        let (ok2, count, _): (bool, Option<i64>, String) =
            self.call(token, "getChatMemberCount", Some(&count_params)).await?;
        if ok2 {
            info.member_count = count.unwrap_or(0);
        }

        Ok(info)
    }

    /// Send a disclosure message to a chat.
    pub async fn send_message(
        &self,
        token: &str,
        chat_id: i64,
        message: &str,
    ) -> Result<SendResult> {
        let bot = BotInfo {
            token: token.to_string(),
            bot_id: 0,
            username: String::new(),
            first_name: String::new(),
            source: String::new(),
        };
        let chat = ChatInfo {
            chat_id,
            title: String::new(),
            chat_type: String::new(),
            username: String::new(),
            member_count: 0,
            description: String::new(),
        };

        // Try HTML first
        let params = serde_json::json!({
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        });

        let (ok, result, error): (bool, Option<serde_json::Value>, String) =
            self.call(token, "sendMessage", Some(&params)).await?;

        // If HTML parsing failed, retry as plain text
        if !ok && error.to_lowercase().contains("can't parse entities") {
            tracing::warn!("HTML parse failed for chat {chat_id}, retrying as plain text");
            let plain_params = serde_json::json!({
                "chat_id": chat_id,
                "text": message,
                "disable_web_page_preview": true,
            });

            let (ok2, result2, error2): (bool, Option<serde_json::Value>, String) =
                self.call(token, "sendMessage", Some(&plain_params)).await?;

            if ok2 {
                let msg_id = result2
                    .and_then(|r| r.get("message_id").and_then(|v| v.as_i64()))
                    .unwrap_or(0);
                return Ok(SendResult {
                    bot,
                    chat,
                    success: true,
                    error: String::new(),
                    message_id: msg_id,
                });
            } else {
                return Ok(SendResult {
                    bot,
                    chat,
                    success: false,
                    error: error2,
                    message_id: 0,
                });
            }
        }

        if ok {
            let msg_id = result
                .and_then(|r| r.get("message_id").and_then(|v| v.as_i64()))
                .unwrap_or(0);
            Ok(SendResult {
                bot,
                chat,
                success: true,
                error: String::new(),
                message_id: msg_id,
            })
        } else {
            Ok(SendResult {
                bot,
                chat,
                success: false,
                error,
                message_id: 0,
            })
        }
    }

    /// Send a disclosure to all chats, respecting rate limits.
    pub async fn send_to_all_chats(
        &self,
        token: &str,
        chats: &[ChatInfo],
        message: &str,
    ) -> Result<Vec<SendResult>> {
        let mut results = Vec::new();

        for chat in chats {
            let mut result = self.send_message(token, chat.chat_id, message).await?;
            result.chat = chat.clone();
            results.push(result);

            // Rate limit: 1 msg/sec for groups, 0.3s for private
            let delay = if ["group", "supergroup", "channel"].contains(&chat.chat_type.as_str()) {
                1100
            } else {
                300
            };
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }

        Ok(results)
    }
}

/// Exponential backoff with jitter.
fn backoff(attempt: u32) -> Duration {
    let base = 2u64.pow(attempt);
    let jitter = rand_jitter();
    Duration::from_millis(base * 1000 + jitter)
}

/// Simple pseudo-random jitter (0-999ms) without pulling in rand crate.
fn rand_jitter() -> u64 {
    use std::time::SystemTime;
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64
        % 1000
}
