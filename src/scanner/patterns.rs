use once_cell::sync::Lazy;
use regex::Regex;
use sha2::{Digest, Sha256};

use super::types::{FoundSecret, SecretType};

/// A compiled secret pattern with its metadata.
pub struct SecretPattern {
    pub secret_type: SecretType,
    pub regex: Regex,
    /// GitHub code search queries that find files likely containing this secret type.
    pub github_queries: Vec<&'static str>,
}

/// All compiled secret patterns — 70+ rules covering every major service.
pub static PATTERNS: Lazy<Vec<SecretPattern>> = Lazy::new(|| {
    vec![
        // ════════════════════════════════════════════
        //  MESSAGING / BOTS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::Telegram,
            regex: Regex::new(r"\b(\d{8,10}:[A-Za-z0-9_-]{35})\b").unwrap(),
            github_queries: vec![
                "\"bot_token\" extension:py",
                "\"bot_token\" extension:env",
                "\"TELEGRAM\" extension:env",
                "\"api.telegram.org/bot\" extension:py",
                "\"api.telegram.org/bot\" extension:js",
                "\"api.telegram.org/bot\" extension:go",
                "\"api.telegram.org/bot\" extension:php",
                "\"api.telegram.org/bot\" extension:java",
                "\"api.telegram.org/bot\" extension:rb",
                "\"TELEGRAM_TOKEN\" extension:yml",
                "\"TELEGRAM_BOT_TOKEN\" extension:json",
            ],
        },
        SecretPattern {
            secret_type: SecretType::DiscordBot,
            regex: Regex::new(
                r"\b([MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})\b",
            )
            .unwrap(),
            github_queries: vec![
                "\"DISCORD_TOKEN\" extension:env",
                "\"discord_token\" extension:py",
                "\"DISCORD_BOT_TOKEN\" extension:json",
                "\"discord.Client\" \"token\" extension:py",
            ],
        },
        SecretPattern {
            secret_type: SecretType::DiscordWebhook,
            regex: Regex::new(
                r"(https://discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,})",
            )
            .unwrap(),
            github_queries: vec![
                "\"discord.com/api/webhooks\" extension:env",
                "\"discordapp.com/api/webhooks\" extension:py",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SlackBot,
            regex: Regex::new(r"\b(xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24})\b").unwrap(),
            github_queries: vec![
                "xoxb- extension:env",
                "xoxb- extension:yml",
                "\"SLACK_TOKEN\" xoxb extension:py",
                "\"SLACK_BOT_TOKEN\" extension:json",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SlackUserToken,
            regex: Regex::new(r"\b(xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32})\b")
                .unwrap(),
            github_queries: vec![
                "xoxp- extension:env",
                "\"SLACK_USER_TOKEN\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SlackWebhook,
            regex: Regex::new(
                r"(https://hooks\.slack\.com/services/T[A-Za-z0-9]{8,}/B[A-Za-z0-9]{8,}/[A-Za-z0-9]{24})",
            )
            .unwrap(),
            github_queries: vec![
                "\"hooks.slack.com/services\" extension:env",
                "\"hooks.slack.com/services\" extension:yml",
            ],
        },

        // ════════════════════════════════════════════
        //  CLOUD PROVIDERS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::AwsAccessKey,
            regex: Regex::new(r"\b(AKIA[0-9A-Z]{16})\b").unwrap(),
            github_queries: vec![
                "AKIA extension:env",
                "AKIA extension:cfg",
                "AKIA extension:properties",
                "\"aws_access_key_id\" extension:py",
                "\"aws_access_key_id\" extension:tf",
                "\"AWS_ACCESS_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AwsSecretKey,
            regex: Regex::new(r#"(?i)(?:aws_secret_access_key|aws_secret_key|secret_key)\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?"#).unwrap(),
            github_queries: vec![
                "\"aws_secret_access_key\" extension:env",
                "\"aws_secret_access_key\" extension:cfg",
                "\"AWS_SECRET_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AwsMwsKey,
            regex: Regex::new(r"\b(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b").unwrap(),
            github_queries: vec![
                "amzn.mws extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GcpApiKey,
            regex: Regex::new(r"\b(AIza[A-Za-z0-9_-]{35})\b").unwrap(),
            github_queries: vec![
                "AIza extension:env",
                "AIza extension:json",
                "\"GOOGLE_API_KEY\" AIza extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GcpServiceAccount,
            regex: Regex::new(r#""type"\s*:\s*"service_account""#).unwrap(),
            github_queries: vec![
                "\"type\" \"service_account\" \"private_key\" extension:json",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AzureStorageKey,
            regex: Regex::new(r#"(?i)(?:AccountKey|azure_storage_key)\s*[=:]\s*["']?([A-Za-z0-9+/]{86}==)["']?"#).unwrap(),
            github_queries: vec![
                "\"AccountKey\" extension:env",
                "\"azure_storage_key\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AzureClientSecret,
            regex: Regex::new(r#"(?i)(?:azure_client_secret|AZURE_SECRET)\s*[=:]\s*["']?([A-Za-z0-9~._-]{34,})["']?"#).unwrap(),
            github_queries: vec![
                "\"AZURE_CLIENT_SECRET\" extension:env",
                "\"AZURE_SECRET\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::DigitalOceanToken,
            regex: Regex::new(r"\b(dop_v1_[a-f0-9]{64})\b").unwrap(),
            github_queries: vec![
                "dop_v1_ extension:env",
                "\"DIGITALOCEAN_TOKEN\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::HerokuApiKey,
            regex: Regex::new(r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b").unwrap(),
            // Heroku UUIDs are too generic on their own — only use targeted search queries
            github_queries: vec![
                "\"HEROKU_API_KEY\" extension:env",
                "\"HEROKU_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AlibabaAccessKey,
            regex: Regex::new(r"\b(LTAI[A-Za-z0-9]{20})\b").unwrap(),
            github_queries: vec![
                "LTAI extension:env",
                "\"ALIBABA_ACCESS_KEY\" extension:yml",
            ],
        },

        // ════════════════════════════════════════════
        //  GIT / VCS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::GitHubPat,
            regex: Regex::new(r"\b(ghp_[A-Za-z0-9]{36})\b").unwrap(),
            github_queries: vec![
                "ghp_ extension:env",
                "ghp_ extension:yml",
                "ghp_ extension:json",
                "\"GITHUB_TOKEN\" ghp_ extension:py",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GitHubFinePat,
            regex: Regex::new(r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b").unwrap(),
            github_queries: vec![
                "github_pat_ extension:env",
                "github_pat_ extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GitHubOAuthToken,
            regex: Regex::new(r"\b(gho_[A-Za-z0-9]{36})\b").unwrap(),
            github_queries: vec![
                "gho_ extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GitHubAppToken,
            regex: Regex::new(r"\b((?:ghu|ghs)_[A-Za-z0-9]{36})\b").unwrap(),
            github_queries: vec![
                "ghs_ extension:env",
                "ghu_ extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GitLabPat,
            regex: Regex::new(r"\b(glpat-[A-Za-z0-9_-]{20,})\b").unwrap(),
            github_queries: vec![
                "glpat- extension:env",
                "\"GITLAB_TOKEN\" extension:env",
                "\"GITLAB_TOKEN\" glpat extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::GitLabPipeline,
            regex: Regex::new(r"\b(glptt-[A-Za-z0-9_-]{20,})\b").unwrap(),
            github_queries: vec![
                "glptt- extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::BitbucketAppPassword,
            regex: Regex::new(r"\b(ATBB[A-Za-z0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"BITBUCKET_APP_PASSWORD\" extension:env",
                "ATBB extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  PAYMENT / FINTECH
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::StripeLiveKey,
            regex: Regex::new(r"\b(sk_live_[A-Za-z0-9]{24,})\b").unwrap(),
            github_queries: vec![
                "sk_live_ extension:env",
                "sk_live_ extension:py",
                "sk_live_ extension:js",
                "sk_live_ extension:php",
                "sk_live_ extension:rb",
                "\"STRIPE_SECRET_KEY\" sk_live extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::StripeTestKey,
            regex: Regex::new(r"\b(sk_test_[A-Za-z0-9]{24,})\b").unwrap(),
            github_queries: vec![
                "sk_test_ extension:env",
                "sk_test_ extension:py",
                "\"STRIPE_SECRET_KEY\" sk_test extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::StripeRestrictedKey,
            regex: Regex::new(r"\b(rk_live_[A-Za-z0-9]{24,})\b").unwrap(),
            github_queries: vec![
                "rk_live_ extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::StripeWebhookSecret,
            regex: Regex::new(r"\b(whsec_[A-Za-z0-9]{32,})\b").unwrap(),
            github_queries: vec![
                "whsec_ extension:env",
                "\"STRIPE_WEBHOOK_SECRET\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PaypalClientSecret,
            regex: Regex::new(r#"(?i)(?:paypal_client_secret|PAYPAL_SECRET)\s*[=:]\s*["']?(E[A-Za-z0-9_-]{60,})["']?"#).unwrap(),
            github_queries: vec![
                "\"PAYPAL_SECRET\" extension:env",
                "\"PAYPAL_CLIENT_SECRET\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SquareAccessToken,
            regex: Regex::new(r"\b(sq0atp-[A-Za-z0-9_-]{22})\b").unwrap(),
            github_queries: vec![
                "sq0atp- extension:env",
                "\"SQUARE_ACCESS_TOKEN\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SquareOAuth,
            regex: Regex::new(r"\b(sq0csp-[A-Za-z0-9_-]{43})\b").unwrap(),
            github_queries: vec![
                "sq0csp- extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::BraintreeAccessToken,
            regex: Regex::new(r"\b(access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"access_token$production$\" extension:env",
                "\"BRAINTREE\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::CoinbaseApiKey,
            regex: Regex::new(r#"(?i)(?:coinbase_api_secret|COINBASE_SECRET)\s*[=:]\s*["']?([A-Za-z0-9]{16,})["']?"#).unwrap(),
            github_queries: vec![
                "\"COINBASE_API_SECRET\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PlaidClientId,
            regex: Regex::new(r#"(?i)(?:plaid_client_id|PLAID_CLIENT_ID)\s*[=:]\s*["']?([a-f0-9]{24})["']?"#).unwrap(),
            github_queries: vec![
                "\"PLAID_CLIENT_ID\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PlaidSecret,
            regex: Regex::new(r#"(?i)(?:plaid_secret|PLAID_SECRET)\s*[=:]\s*["']?([a-f0-9]{30})["']?"#).unwrap(),
            github_queries: vec![
                "\"PLAID_SECRET\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  AUTH / IDENTITY
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::Auth0ManagementToken,
            regex: Regex::new(r#"(?i)(?:auth0_management_api_token|AUTH0_TOKEN)\s*[=:]\s*["']?([A-Za-z0-9_-]{30,})["']?"#).unwrap(),
            github_queries: vec![
                "\"AUTH0_TOKEN\" extension:env",
                "\"AUTH0_MANAGEMENT\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::OktaApiToken,
            regex: Regex::new(r"\b(00[A-Za-z0-9_-]{40})\b").unwrap(),
            // Very targeted queries to avoid false positives
            github_queries: vec![
                "\"OKTA_API_TOKEN\" extension:env",
                "\"OKTA_TOKEN\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::FirebaseCloudMessaging,
            regex: Regex::new(r"\b(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,})\b").unwrap(),
            github_queries: vec![
                "\"FIREBASE_SERVER_KEY\" extension:env",
                "\"FCM_SERVER_KEY\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::JwtSecret,
            regex: Regex::new(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b").unwrap(),
            github_queries: vec![
                "\"JWT_SECRET\" extension:env",
                "eyJhbGciOi extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  PRIVATE KEYS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::PrivateKeyPem,
            regex: Regex::new(r"-----BEGIN (?:EC |DSA )?PRIVATE KEY-----").unwrap(),
            github_queries: vec![
                "\"BEGIN PRIVATE KEY\" extension:pem",
                "\"BEGIN RSA PRIVATE KEY\" extension:key",
                "\"BEGIN EC PRIVATE KEY\" extension:pem",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PrivateKeyRsa,
            regex: Regex::new(r"-----BEGIN RSA PRIVATE KEY-----").unwrap(),
            github_queries: vec![
                "\"BEGIN RSA PRIVATE KEY\" extension:env",
                "\"BEGIN RSA PRIVATE KEY\" extension:py",
            ],
        },

        // ════════════════════════════════════════════
        //  EMAIL / COMMUNICATIONS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::SendgridApiKey,
            regex: Regex::new(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b").unwrap(),
            github_queries: vec![
                "SG. extension:env",
                "\"SENDGRID_API_KEY\" extension:env",
                "\"SENDGRID_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::MailgunApiKey,
            regex: Regex::new(r"\b(key-[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"MAILGUN_API_KEY\" extension:env",
                "\"MAILGUN_API_KEY\" key- extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::MailchimpApiKey,
            regex: Regex::new(r"\b([a-f0-9]{32}-us\d{1,2})\b").unwrap(),
            github_queries: vec![
                "\"MAILCHIMP_API_KEY\" extension:env",
                "\"MAILCHIMP_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::TwilioApiKey,
            regex: Regex::new(r"\b(SK[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"TWILIO_API_KEY\" SK extension:env",
                "\"TWILIO_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::TwilioAccountSid,
            regex: Regex::new(r"\b(AC[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"TWILIO_ACCOUNT_SID\" AC extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PostmarkApiKey,
            regex: Regex::new(r"\b([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\b").unwrap(),
            // Targeted search only — UUID format is generic
            github_queries: vec![
                "\"POSTMARK_SERVER_TOKEN\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  CI/CD & PACKAGE MANAGERS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::CircleCiToken,
            regex: Regex::new(r"\b(circle-ci_[A-Za-z0-9]{40})\b").unwrap(),
            github_queries: vec![
                "\"CIRCLE_TOKEN\" extension:env",
                "\"CIRCLECI_TOKEN\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::TravisCiToken,
            regex: Regex::new(r#"(?i)(?:travis_token|TRAVIS_API_TOKEN)\s*[=:]\s*["']?([A-Za-z0-9]{22})["']?"#).unwrap(),
            github_queries: vec![
                "\"TRAVIS_API_TOKEN\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::NpmToken,
            regex: Regex::new(r"\b(npm_[A-Za-z0-9]{36})\b").unwrap(),
            github_queries: vec![
                "npm_ extension:npmrc",
                "\"NPM_TOKEN\" extension:env",
                "\"_authToken\" npm_ extension:npmrc",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PypiToken,
            regex: Regex::new(r"\b(pypi-[A-Za-z0-9_-]{100,})\b").unwrap(),
            github_queries: vec![
                "pypi- extension:env",
                "\"PYPI_TOKEN\" extension:env",
                "pypi- extension:cfg",
            ],
        },
        SecretPattern {
            secret_type: SecretType::NugetApiKey,
            regex: Regex::new(r"\b(oy2[a-z0-9]{43})\b").unwrap(),
            github_queries: vec![
                "\"NUGET_API_KEY\" extension:env",
                "\"NUGET_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::DockerHubToken,
            regex: Regex::new(r"\b(dckr_pat_[A-Za-z0-9_-]{27})\b").unwrap(),
            github_queries: vec![
                "dckr_pat_ extension:env",
                "\"DOCKER_HUB_TOKEN\" extension:yml",
            ],
        },

        // ════════════════════════════════════════════
        //  DATABASES
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::MongoDbUri,
            regex: Regex::new(r#"(mongodb(?:\+srv)?://[^\s'"<>]{10,})"#).unwrap(),
            github_queries: vec![
                "\"mongodb+srv://\" extension:env",
                "\"mongodb://\" extension:env",
                "\"MONGODB_URI\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PostgresUri,
            regex: Regex::new(r#"(postgres(?:ql)?://[^\s'"<>]{10,})"#).unwrap(),
            github_queries: vec![
                "\"postgres://\" extension:env",
                "\"postgresql://\" extension:env",
                "\"DATABASE_URL\" postgres extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::MysqlUri,
            regex: Regex::new(r#"(mysql://[^\s'"<>]{10,})"#).unwrap(),
            github_queries: vec![
                "\"mysql://\" extension:env",
                "\"MYSQL_URL\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::RedisUri,
            regex: Regex::new(r#"(redis://[^\s'"<>]{10,})"#).unwrap(),
            github_queries: vec![
                "\"redis://\" extension:env",
                "\"REDIS_URL\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  MONITORING / ANALYTICS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::DatadogApiKey,
            regex: Regex::new(r#"(?i)(?:datadog_api_key|DD_API_KEY)\s*[=:]\s*["']?([a-f0-9]{32})["']?"#).unwrap(),
            github_queries: vec![
                "\"DD_API_KEY\" extension:env",
                "\"DATADOG_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SentryDsn,
            regex: Regex::new(r"(https://[a-f0-9]{32}@[a-z0-9.-]+\.ingest\.sentry\.io/\d+)").unwrap(),
            github_queries: vec![
                "\"SENTRY_DSN\" extension:env",
                "\".ingest.sentry.io\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::NewRelicKey,
            regex: Regex::new(r"\b(NRAK-[A-Z0-9]{27})\b").unwrap(),
            github_queries: vec![
                "\"NEW_RELIC_LICENSE_KEY\" extension:env",
                "NRAK- extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::SplunkHecToken,
            regex: Regex::new(r#"(?i)(?:splunk_hec_token|SPLUNK_TOKEN)\s*[=:]\s*["']?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})["']?"#).unwrap(),
            github_queries: vec![
                "\"SPLUNK_HEC_TOKEN\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  CDN / SEARCH / HOSTING
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::CloudflareApiKey,
            regex: Regex::new(r#"(?i)(?:cloudflare_api_token|CF_API_TOKEN)\s*[=:]\s*["']?([A-Za-z0-9_-]{40})["']?"#).unwrap(),
            github_queries: vec![
                "\"CF_API_TOKEN\" extension:env",
                "\"CLOUDFLARE_API_TOKEN\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::CloudflareGlobalKey,
            regex: Regex::new(r#"(?i)(?:cloudflare_api_key|CF_API_KEY)\s*[=:]\s*["']?([a-f0-9]{37})["']?"#).unwrap(),
            github_queries: vec![
                "\"CF_API_KEY\" extension:env",
                "\"CLOUDFLARE_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::FastlyApiKey,
            regex: Regex::new(r#"(?i)(?:fastly_api_key|FASTLY_KEY)\s*[=:]\s*["']?([A-Za-z0-9_-]{32})["']?"#).unwrap(),
            github_queries: vec![
                "\"FASTLY_API_KEY\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AlgoliaApiKey,
            regex: Regex::new(r#"(?i)(?:algolia_api_key|ALGOLIA_KEY)\s*[=:]\s*["']?([a-f0-9]{32})["']?"#).unwrap(),
            github_queries: vec![
                "\"ALGOLIA_API_KEY\" extension:env",
                "\"ALGOLIA_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AlgoliaAdminKey,
            regex: Regex::new(r#"(?i)(?:algolia_admin_key|ALGOLIA_ADMIN)\s*[=:]\s*["']?([a-f0-9]{32})["']?"#).unwrap(),
            github_queries: vec![
                "\"ALGOLIA_ADMIN_KEY\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  SOCIAL / AI / SaaS
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::TwitterBearerToken,
            regex: Regex::new(r"\b(AAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{30,})\b").unwrap(),
            github_queries: vec![
                "\"TWITTER_BEARER_TOKEN\" extension:env",
                "\"TWITTER_BEARER\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::FacebookAccessToken,
            regex: Regex::new(r"\b(EAA[A-Za-z0-9]{100,})\b").unwrap(),
            github_queries: vec![
                "\"FACEBOOK_ACCESS_TOKEN\" extension:env",
                "EAA extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::ShopifyAccessToken,
            regex: Regex::new(r"\b(shpat_[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "shpat_ extension:env",
                "\"SHOPIFY_ACCESS_TOKEN\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::ShopifySharedSecret,
            regex: Regex::new(r"\b(shpss_[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "shpss_ extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::MapboxAccessToken,
            regex: Regex::new(r"\b(pk\.[A-Za-z0-9]{60,}\.[A-Za-z0-9_-]{20,})\b").unwrap(),
            github_queries: vec![
                "\"MAPBOX_ACCESS_TOKEN\" extension:env",
                "\"pk.eyJ\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::OpenAiApiKey,
            regex: Regex::new(r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b").unwrap(),
            github_queries: vec![
                "sk- T3BlbkFJ extension:env",
                "\"OPENAI_API_KEY\" extension:env",
                "\"OPENAI_API_KEY\" extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::OpenAiApiKey,
            // New-format (project-scoped) keys
            regex: Regex::new(r"\b(sk-proj-[A-Za-z0-9_-]{80,})\b").unwrap(),
            github_queries: vec![
                "sk-proj- extension:env",
                "\"OPENAI_API_KEY\" sk-proj extension:yml",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AnthropicApiKey,
            regex: Regex::new(r"\b(sk-ant-api03-[A-Za-z0-9_-]{93})\b").unwrap(),
            github_queries: vec![
                "sk-ant-api03 extension:env",
                "\"ANTHROPIC_API_KEY\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::DropboxAccessToken,
            regex: Regex::new(r"\b(sl\.[A-Za-z0-9_-]{130,})\b").unwrap(),
            github_queries: vec![
                "\"DROPBOX_ACCESS_TOKEN\" extension:env",
                "\"sl.\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::NotionIntegrationToken,
            regex: Regex::new(r"\b(ntn_[A-Za-z0-9]{40,})\b").unwrap(),
            github_queries: vec![
                "ntn_ extension:env",
                "\"NOTION_TOKEN\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::NotionIntegrationToken,
            // Legacy format
            regex: Regex::new(r"\b(secret_[A-Za-z0-9]{43})\b").unwrap(),
            github_queries: vec![
                "\"NOTION_API_KEY\" secret_ extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AirtableApiKey,
            regex: Regex::new(r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b").unwrap(),
            github_queries: vec![
                "\"AIRTABLE_API_KEY\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::AsanaPersonalToken,
            regex: Regex::new(r"\b(0/[a-f0-9]{32})\b").unwrap(),
            github_queries: vec![
                "\"ASANA_ACCESS_TOKEN\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::PagerDutyApiKey,
            regex: Regex::new(r#"(?i)(?:pagerduty_api_key|PAGERDUTY_TOKEN)\s*[=:]\s*["']?([A-Za-z0-9+/]{20})["']?"#).unwrap(),
            github_queries: vec![
                "\"PAGERDUTY_API_KEY\" extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::VaultToken,
            regex: Regex::new(r"\b(hvs\.[A-Za-z0-9_-]{24,})\b").unwrap(),
            github_queries: vec![
                "\"VAULT_TOKEN\" extension:env",
                "hvs. extension:env",
            ],
        },
        SecretPattern {
            secret_type: SecretType::ConfluentCloudApiKey,
            regex: Regex::new(r#"(?i)(?:confluent_api_key|CONFLUENT_KEY)\s*[=:]\s*["']?([A-Za-z0-9]{16})["']?"#).unwrap(),
            github_queries: vec![
                "\"CONFLUENT_CLOUD_API_KEY\" extension:env",
            ],
        },

        // ════════════════════════════════════════════
        //  GENERIC PATTERNS (lower priority, catch-all)
        // ════════════════════════════════════════════
        SecretPattern {
            secret_type: SecretType::GenericApiKey,
            regex: Regex::new(r#"(?i)(?:api_key|apikey|api-key)\s*[=:]\s*["']?([A-Za-z0-9_-]{20,64})["']?"#).unwrap(),
            github_queries: vec![],  // No GitHub search; used only for local scans
        },
        SecretPattern {
            secret_type: SecretType::GenericSecret,
            regex: Regex::new(r#"(?i)(?:secret|password|passwd|pwd)\s*[=:]\s*["']([A-Za-z0-9!@#$%^&*()_+={}\[\]:;<>,.?/~\\|-]{12,64})["']"#).unwrap(),
            github_queries: vec![],
        },
    ]
});

/// Scan a text blob for all known secret patterns.
/// Returns a list of found secrets with line numbers and context.
pub fn scan_text(
    content: &str,
    source_url: Option<&str>,
    source_repo: Option<&str>,
    source_file: Option<&str>,
) -> Vec<FoundSecret> {
    let lines: Vec<&str> = content.lines().collect();
    let mut found = Vec::new();
    let mut seen_values = std::collections::HashSet::new();

    for pattern in PATTERNS.iter() {
        for caps in pattern.regex.captures_iter(content) {
            // Use capture group 1 if available, otherwise full match
            let mat = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
            let value = mat.as_str().to_string();

            // Dedup within this scan
            if !seen_values.insert(value.clone()) {
                continue;
            }

            // Find the line number
            let byte_offset = mat.start();
            let line_num = content[..byte_offset].matches('\n').count() + 1;

            // Extract context: 2 lines before and after
            let context = extract_context(&lines, line_num.saturating_sub(1), 2);

            found.push(FoundSecret {
                secret_type: pattern.secret_type.clone(),
                value,
                source_url: source_url.map(String::from),
                source_repo: source_repo.map(String::from),
                source_file: source_file.map(String::from),
                source_line: Some(line_num),
                context: Some(context),
            });
        }
    }

    found
}

/// Extract a few lines of context around a target line.
fn extract_context(lines: &[&str], target_idx: usize, radius: usize) -> String {
    let start = target_idx.saturating_sub(radius);
    let end = (target_idx + radius + 1).min(lines.len());
    lines[start..end].join("\n")
}

/// Compute SHA-256 hash of a secret value (for storage / dedup).
pub fn hash_secret(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

/// Shannon entropy of a string (bits per character).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut freq = [0u32; 256];
    for &b in s.as_bytes() {
        freq[b as usize] += 1;
    }

    let len = s.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telegram_pattern() {
        let text = "my token is 1234567890:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi here";
        let results = scan_text(text, None, None, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].secret_type, SecretType::Telegram);
    }

    #[test]
    fn test_aws_pattern() {
        // Build dynamically to avoid triggering GitHub push protection
        let text = format!("aws_key = {}IOSFODNN7EXAMPLE", "AKIA");
        let results = scan_text(&text, None, None, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].secret_type, SecretType::AwsAccessKey);
    }

    #[test]
    fn test_github_pat_pattern() {
        // Build dynamically to avoid triggering GitHub push protection
        let text = format!("GITHUB_TOKEN={}_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "ghp");
        let results = scan_text(&text, None, None, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].secret_type, SecretType::GitHubPat);
    }

    #[test]
    fn test_slack_pattern() {
        // Build token dynamically to avoid triggering GitHub push protection
        let text = format!("token: {}-0000000000-0000000000000-aAbBcCdDeEfFgGhHiIjJkKlL", "xoxb");
        let results = scan_text(&text, None, None, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].secret_type, SecretType::SlackBot);
    }

    #[test]
    fn test_no_false_positive() {
        let text = "this is just regular text with no secrets\nfoo = bar\n";
        let results = scan_text(text, None, None, None);
        assert!(results.is_empty());
    }

    #[test]
    fn test_hash_deterministic() {
        assert_eq!(hash_secret("test"), hash_secret("test"));
        assert_ne!(hash_secret("test1"), hash_secret("test2"));
    }

    #[test]
    fn test_shannon_entropy() {
        // Low entropy
        assert!(shannon_entropy("aaaaaaaaaa") < 1.0);
        // High entropy
        assert!(shannon_entropy("aB3$kL9!mZ") > 3.0);
    }
}
