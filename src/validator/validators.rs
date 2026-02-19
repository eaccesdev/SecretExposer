use anyhow::Result;
use reqwest::Client;

use crate::scanner::types::{FoundSecret, SecretType};
use super::ValidationResult;

/// Validate a secret against its respective API.
/// Returns None if no validator exists for this secret type.
pub async fn validate_secret(
    client: &Client,
    secret: &FoundSecret,
) -> Result<Option<ValidationResult>> {
    match &secret.secret_type {
        SecretType::GitHubPat | SecretType::GitHubFinePat => validate_github_pat(client, &secret.value).await,
        SecretType::GitHubOAuthToken | SecretType::GitHubAppToken => validate_github_pat(client, &secret.value).await,
        SecretType::Telegram => validate_telegram_bot(client, &secret.value).await,
        SecretType::SlackBot | SecretType::SlackUserToken => validate_slack_token(client, &secret.value).await,
        SecretType::DiscordBot => validate_discord_bot(client, &secret.value).await,
        SecretType::AwsAccessKey => validate_aws_key(client, &secret.value).await,
        SecretType::StripeLiveKey | SecretType::StripeTestKey | SecretType::StripeRestrictedKey => {
            validate_stripe_key(client, &secret.value).await
        }
        SecretType::OpenAiApiKey => validate_openai_key(client, &secret.value).await,
        SecretType::AnthropicApiKey => validate_anthropic_key(client, &secret.value).await,
        SecretType::SendgridApiKey => validate_sendgrid_key(client, &secret.value).await,
        SecretType::TwilioApiKey | SecretType::TwilioAccountSid => Ok(None), // Need both SID + key
        SecretType::GitLabPat => validate_gitlab_pat(client, &secret.value).await,
        SecretType::HerokuApiKey => validate_heroku_key(client, &secret.value).await,
        SecretType::DatadogApiKey => validate_datadog_key(client, &secret.value).await,
        SecretType::MailgunApiKey => validate_mailgun_key(client, &secret.value).await,
        SecretType::MapboxAccessToken => validate_mapbox_token(client, &secret.value).await,
        SecretType::NpmToken => validate_npm_token(client, &secret.value).await,
        SecretType::CloudflareApiKey => validate_cloudflare_token(client, &secret.value).await,
        SecretType::DigitalOceanToken => validate_digitalocean_token(client, &secret.value).await,
        SecretType::VaultToken => Ok(None), // Need vault address
        _ => Ok(None),
    }
}

// ── GitHub PAT ────────────────────────────────────────────

async fn validate_github_pat(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.github.com/user")
        .header("Authorization", format!("Bearer {token}"))
        .header("User-Agent", "secret-exposer/0.1")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": body.get("login").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "name": body.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "scopes": "check x-oauth-scopes header",
            "public_repos": body.get("public_repos").and_then(|v| v.as_u64()).unwrap_or(0),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Telegram Bot ──────────────────────────────────────────

async fn validate_telegram_bot(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let url = format!("https://api.telegram.org/bot{}/getMe", token);
    let resp = client.get(&url).send().await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();

    let is_live = body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);

    let info = if is_live {
        let result = body.get("result").cloned().unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": format!("@{}", result.get("username").and_then(|v| v.as_str()).unwrap_or("unknown")),
            "bot_id": result.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
            "first_name": result.get("first_name").and_then(|v| v.as_str()).unwrap_or(""),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Slack Token ───────────────────────────────────────────

async fn validate_slack_token(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .post("https://slack.com/api/auth.test")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send()
        .await?;

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    let is_live = body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);

    let info = if is_live {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": body.get("user").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "team": body.get("team").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "team_id": body.get("team_id").and_then(|v| v.as_str()).unwrap_or(""),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
            "error": body.get("error").and_then(|v| v.as_str()).unwrap_or(""),
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Discord Bot ───────────────────────────────────────────

async fn validate_discord_bot(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://discord.com/api/v10/users/@me")
        .header("Authorization", format!("Bot {token}"))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": format!("{}#{}", 
                body.get("username").and_then(|v| v.as_str()).unwrap_or("unknown"),
                body.get("discriminator").and_then(|v| v.as_str()).unwrap_or("0")),
            "bot_id": body.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── AWS Access Key ────────────────────────────────────────

async fn validate_aws_key(_client: &Client, _key: &str) -> Result<Option<ValidationResult>> {
    // AWS validation requires both access key + secret key + calling STS
    // We can only validate the format here
    Ok(Some(ValidationResult {
        is_live: false, // Can't determine without secret key
        validation_type: "format_only".to_string(),
        response_info: serde_json::json!({
            "note": "AWS validation requires both access key and secret key. Format appears valid.",
        }),
    }))
}

// ── Stripe Key ────────────────────────────────────────────

async fn validate_stripe_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.stripe.com/v1/charges?limit=1")
        .basic_auth(key, Option::<&str>::None)
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active stripe key" } else { "invalid/revoked" },
        "key_type": if key.starts_with("sk_live_") { "live" } 
                    else if key.starts_with("sk_test_") { "test" }
                    else { "restricted" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── OpenAI Key ────────────────────────────────────────────

async fn validate_openai_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.openai.com/v1/models")
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active openai key" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Anthropic Key ─────────────────────────────────────────

async fn validate_anthropic_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.anthropic.com/v1/models")
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await?;

    let status = resp.status();
    // 200 = valid, 401 = invalid
    let is_live = status.is_success();

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active anthropic key" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── SendGrid Key ──────────────────────────────────────────

async fn validate_sendgrid_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.sendgrid.com/v3/scopes")
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        let scopes = body.get("scopes")
            .and_then(|v| v.as_array())
            .map(|arr| arr.len())
            .unwrap_or(0);
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "active sendgrid key",
            "scopes_count": scopes,
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── GitLab PAT ────────────────────────────────────────────

async fn validate_gitlab_pat(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://gitlab.com/api/v4/user")
        .header("PRIVATE-TOKEN", token)
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": body.get("username").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "name": body.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Heroku API Key ────────────────────────────────────────

async fn validate_heroku_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.heroku.com/account")
        .header("Authorization", format!("Bearer {key}"))
        .header("Accept", "application/vnd.heroku+json; version=3")
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": body.get("email").and_then(|v| v.as_str()).unwrap_or("unknown"),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Datadog API Key ───────────────────────────────────────

async fn validate_datadog_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.datadoghq.com/api/v1/validate")
        .header("DD-API-KEY", key)
        .send()
        .await?;

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    let is_live = body.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active datadog key" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Mailgun API Key ───────────────────────────────────────

async fn validate_mailgun_key(client: &Client, key: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.mailgun.net/v3/domains")
        .basic_auth("api", Some(key))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active mailgun key" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Mapbox Token ──────────────────────────────────────────

async fn validate_mapbox_token(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let url = format!("https://api.mapbox.com/geocoding/v5/mapbox.places/test.json?access_token={}", token);
    let resp = client.get(&url).send().await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active mapbox token" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── npm Token ─────────────────────────────────────────────

async fn validate_npm_token(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://registry.npmjs.org/-/whoami")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": body.get("username").and_then(|v| v.as_str()).unwrap_or("unknown"),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── Cloudflare API Token ──────────────────────────────────

async fn validate_cloudflare_token(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.cloudflare.com/client/v4/user/tokens/verify")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?;

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    let is_live = body.get("success").and_then(|v| v.as_bool()).unwrap_or(false);

    let info = serde_json::json!({
        "status_code": status.as_u16(),
        "identity": if is_live { "active cloudflare token" } else { "invalid/revoked" },
    });

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}

// ── DigitalOcean Token ────────────────────────────────────

async fn validate_digitalocean_token(client: &Client, token: &str) -> Result<Option<ValidationResult>> {
    let resp = client
        .get("https://api.digitalocean.com/v2/account")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?;

    let status = resp.status();
    let is_live = status.is_success();

    let info = if is_live {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        let account = body.get("account").cloned().unwrap_or_default();
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": account.get("email").and_then(|v| v.as_str()).unwrap_or("unknown"),
        })
    } else {
        serde_json::json!({
            "status_code": status.as_u16(),
            "identity": "invalid/revoked",
        })
    };

    Ok(Some(ValidationResult {
        is_live,
        validation_type: "api_check".to_string(),
        response_info: info,
    }))
}
