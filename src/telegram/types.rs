use serde::{Deserialize, Serialize};

/// Bot information returned by Telegram's getMe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotInfo {
    pub token: String,
    pub bot_id: i64,
    pub username: String,
    pub first_name: String,
    pub source: String,
}

impl BotInfo {
    pub fn display(&self) -> String {
        format!("@{} ({})", self.username, self.first_name)
    }
}

/// Chat/group info from Telegram.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatInfo {
    pub chat_id: i64,
    pub title: String,
    pub chat_type: String,
    pub username: String,
    pub member_count: i64,
    pub description: String,
}

impl ChatInfo {
    pub fn display(&self) -> String {
        let name = if !self.title.is_empty() {
            &self.title
        } else if !self.username.is_empty() {
            &self.username
        } else {
            return self.chat_id.to_string();
        };
        format!("{} ({}, {} members)", name, self.chat_type, self.member_count)
    }
}

/// Result of sending a disclosure message.
#[derive(Debug, Clone, Serialize)]
pub struct SendResult {
    pub bot: BotInfo,
    pub chat: ChatInfo,
    pub success: bool,
    pub error: String,
    pub message_id: i64,
}
