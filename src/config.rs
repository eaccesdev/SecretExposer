use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AppConfig {
    #[serde(default)]
    pub github: GitHubConfig,
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub monitoring: MonitoringConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub scan: ScanConfig,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct GitHubConfig {
    /// GitHub Personal Access Tokens (for PAT pool rotation)
    #[serde(default)]
    pub pats: Vec<String>,
    /// Interval between scan rounds (default: "5m")
    #[serde(default = "default_scan_interval")]
    pub scan_interval: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct TelegramConfig {
    /// Path to default disclosure message file
    pub default_message_file: Option<PathBuf>,
}

/// Configuration for the real-time Telegram monitoring channel.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct MonitoringConfig {
    /// Bot token used to send monitoring alerts (YOUR private bot)
    pub bot_token: Option<String>,
    /// Chat ID of the private monitoring group/channel
    pub chat_id: Option<i64>,
    /// Enable monitoring (default: true if bot_token + chat_id set)
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Minimum severity to report (1-5, default: 1 = everything)
    #[serde(default = "default_min_severity")]
    pub min_severity: u8,
    /// Whether to include source context in messages (default: true)
    #[serde(default = "default_true")]
    pub include_context: bool,
    /// Whether to include the raw secret value (default: false for safety)
    #[serde(default)]
    pub include_raw_value: bool,
    /// Silent mode — send without notification sound (default: false)
    #[serde(default)]
    pub silent: bool,
}

fn default_min_severity() -> u8 {
    1
}

fn default_true() -> bool {
    true
}

impl MonitoringConfig {
    pub fn is_active(&self) -> bool {
        let has_creds = self.bot_token.is_some() && self.chat_id.is_some();
        self.enabled.unwrap_or(has_creds) && has_creds
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ProxyConfig {
    /// Proxy URL (http://, socks5://)
    pub url: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ScanConfig {
    /// Secret types to scan for
    #[serde(default = "default_scan_types")]
    pub types: Vec<String>,
    /// File with custom GitHub search queries
    pub queries_file: Option<PathBuf>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            types: default_scan_types(),
            queries_file: None,
        }
    }
}

fn default_scan_interval() -> String {
    "5m".to_string()
}

fn default_scan_types() -> Vec<String> {
    vec![
        "telegram".into(),
        "aws".into(),
        "github_pat".into(),
        "slack".into(),
        "discord".into(),
    ]
}

impl AppConfig {
    /// Load config from the given path, or try default locations.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        if let Some(p) = path {
            let content = std::fs::read_to_string(p)
                .with_context(|| format!("Failed to read config: {}", p.display()))?;
            let config: AppConfig =
                toml::from_str(&content).with_context(|| "Failed to parse config TOML")?;
            return Ok(config);
        }

        // Try default locations
        let candidates = [
            dirs_config().map(|d| d.join("config.toml")),
            Some(PathBuf::from("secret-exposer.toml")),
        ];

        for candidate in candidates.into_iter().flatten() {
            if candidate.exists() {
                let content = std::fs::read_to_string(&candidate)?;
                let config: AppConfig = toml::from_str(&content)?;
                tracing::info!("Loaded config from {}", candidate.display());
                return Ok(config);
            }
        }

        // Override with env vars if present
        let mut config = AppConfig::default();

        if let Ok(pats) = std::env::var("SECRET_EXPOSER_GITHUB_PATS") {
            config.github.pats = pats.split(',').map(|s| s.trim().to_string()).collect();
        }

        if let Ok(proxy) = std::env::var("SECRET_EXPOSER_PROXY") {
            config.proxy.url = Some(proxy);
        }

        // Monitoring env vars
        if let Ok(token) = std::env::var("SECRET_EXPOSER_MONITOR_BOT_TOKEN") {
            config.monitoring.bot_token = Some(token);
        }
        if let Ok(chat_id) = std::env::var("SECRET_EXPOSER_MONITOR_CHAT_ID") {
            if let Ok(id) = chat_id.parse::<i64>() {
                config.monitoring.chat_id = Some(id);
            }
        }

        Ok(config)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            github: GitHubConfig::default(),
            telegram: TelegramConfig::default(),
            monitoring: MonitoringConfig::default(),
            proxy: ProxyConfig::default(),
            scan: ScanConfig::default(),
        }
    }
}

fn dirs_config() -> Option<PathBuf> {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .map(|d| d.join("secret-exposer"))
}
