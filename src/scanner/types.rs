use serde::Serialize;
use std::fmt;

/// The type of secret detected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum SecretType {
    // ── Messaging / Bots ──
    Telegram,
    DiscordBot,
    DiscordWebhook,
    SlackBot,
    SlackWebhook,
    SlackUserToken,

    // ── Cloud Providers ──
    AwsAccessKey,
    AwsSecretKey,
    AwsMwsKey,
    GcpApiKey,
    GcpServiceAccount,
    AzureStorageKey,
    AzureClientSecret,
    DigitalOceanToken,
    HerokuApiKey,
    AlibabaAccessKey,

    // ── Git / VCS ──
    GitHubPat,
    GitHubFinePat,
    GitHubOAuthToken,
    GitHubAppToken,
    GitLabPat,
    GitLabPipeline,
    BitbucketAppPassword,

    // ── Payment / Fintech ──
    StripeLiveKey,
    StripeTestKey,
    StripeRestrictedKey,
    StripeWebhookSecret,
    PaypalClientSecret,
    SquareAccessToken,
    SquareOAuth,
    BraintreeAccessToken,
    CoinbaseApiKey,
    PlaidClientId,
    PlaidSecret,

    // ── Auth / Identity ──
    Auth0ManagementToken,
    OktaApiToken,
    FirebaseCloudMessaging,
    JwtSecret,
    PrivateKeyPem,
    PrivateKeyRsa,

    // ── Email / Communications ──
    SendgridApiKey,
    MailgunApiKey,
    MailchimpApiKey,
    TwilioApiKey,
    TwilioAccountSid,
    PostmarkApiKey,

    // ── CI/CD ──
    CircleCiToken,
    TravisCiToken,
    JenkinsToken,
    NpmToken,
    PypiToken,
    NugetApiKey,
    DockerHubToken,

    // ── Databases ──
    MongoDbUri,
    PostgresUri,
    MysqlUri,
    RedisUri,

    // ── Monitoring / Analytics ──
    DatadogApiKey,
    SentryDsn,
    NewRelicKey,
    MixpanelToken,
    AmplitudeApiKey,

    // ── CDN / Storage ──
    CloudflareApiKey,
    CloudflareGlobalKey,
    FastlyApiKey,
    AlgoliaApiKey,
    AlgoliaAdminKey,

    // ── Social / Misc ──
    TwitterBearerToken,
    TwitterApiKey,
    FacebookAccessToken,
    LinkedInClientSecret,
    GoogleOAuthClientSecret,
    ShopifyAccessToken,
    ShopifySharedSecret,
    MapboxAccessToken,
    OpenAiApiKey,
    AnthropicApiKey,
    DropboxAccessToken,
    TrelloApiKey,
    AsanaPersonalToken,
    NotionIntegrationToken,
    AirtableApiKey,
    ConfluentCloudApiKey,
    PagerDutyApiKey,
    ZendeskApiToken,
    VaultToken,
    SumoLogicAccessKey,
    SplunkHecToken,

    // ── Generic ──
    GenericApiKey,
    GenericSecret,
    PrivateKey,
    HighEntropy,
}

impl SecretType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::DiscordBot => "discord_bot",
            Self::DiscordWebhook => "discord_webhook",
            Self::SlackBot => "slack_bot",
            Self::SlackWebhook => "slack_webhook",
            Self::SlackUserToken => "slack_user",
            Self::AwsAccessKey => "aws_access_key",
            Self::AwsSecretKey => "aws_secret_key",
            Self::AwsMwsKey => "aws_mws",
            Self::GcpApiKey => "gcp_api_key",
            Self::GcpServiceAccount => "gcp_service_account",
            Self::AzureStorageKey => "azure_storage",
            Self::AzureClientSecret => "azure_client_secret",
            Self::DigitalOceanToken => "digitalocean",
            Self::HerokuApiKey => "heroku",
            Self::AlibabaAccessKey => "alibaba",
            Self::GitHubPat => "github_pat",
            Self::GitHubFinePat => "github_fine_pat",
            Self::GitHubOAuthToken => "github_oauth",
            Self::GitHubAppToken => "github_app",
            Self::GitLabPat => "gitlab_pat",
            Self::GitLabPipeline => "gitlab_pipeline",
            Self::BitbucketAppPassword => "bitbucket",
            Self::StripeLiveKey => "stripe_live",
            Self::StripeTestKey => "stripe_test",
            Self::StripeRestrictedKey => "stripe_restricted",
            Self::StripeWebhookSecret => "stripe_webhook",
            Self::PaypalClientSecret => "paypal",
            Self::SquareAccessToken => "square",
            Self::SquareOAuth => "square_oauth",
            Self::BraintreeAccessToken => "braintree",
            Self::CoinbaseApiKey => "coinbase",
            Self::PlaidClientId => "plaid_client_id",
            Self::PlaidSecret => "plaid_secret",
            Self::Auth0ManagementToken => "auth0",
            Self::OktaApiToken => "okta",
            Self::FirebaseCloudMessaging => "firebase_cm",
            Self::JwtSecret => "jwt",
            Self::PrivateKeyPem => "pem_private_key",
            Self::PrivateKeyRsa => "rsa_private_key",
            Self::SendgridApiKey => "sendgrid",
            Self::MailgunApiKey => "mailgun",
            Self::MailchimpApiKey => "mailchimp",
            Self::TwilioApiKey => "twilio",
            Self::TwilioAccountSid => "twilio_sid",
            Self::PostmarkApiKey => "postmark",
            Self::CircleCiToken => "circleci",
            Self::TravisCiToken => "travis",
            Self::JenkinsToken => "jenkins",
            Self::NpmToken => "npm",
            Self::PypiToken => "pypi",
            Self::NugetApiKey => "nuget",
            Self::DockerHubToken => "dockerhub",
            Self::MongoDbUri => "mongodb",
            Self::PostgresUri => "postgres",
            Self::MysqlUri => "mysql",
            Self::RedisUri => "redis",
            Self::DatadogApiKey => "datadog",
            Self::SentryDsn => "sentry",
            Self::NewRelicKey => "newrelic",
            Self::MixpanelToken => "mixpanel",
            Self::AmplitudeApiKey => "amplitude",
            Self::CloudflareApiKey => "cloudflare",
            Self::CloudflareGlobalKey => "cloudflare_global",
            Self::FastlyApiKey => "fastly",
            Self::AlgoliaApiKey => "algolia",
            Self::AlgoliaAdminKey => "algolia_admin",
            Self::TwitterBearerToken => "twitter_bearer",
            Self::TwitterApiKey => "twitter_api",
            Self::FacebookAccessToken => "facebook",
            Self::LinkedInClientSecret => "linkedin",
            Self::GoogleOAuthClientSecret => "google_oauth",
            Self::ShopifyAccessToken => "shopify",
            Self::ShopifySharedSecret => "shopify_shared",
            Self::MapboxAccessToken => "mapbox",
            Self::OpenAiApiKey => "openai",
            Self::AnthropicApiKey => "anthropic",
            Self::DropboxAccessToken => "dropbox",
            Self::TrelloApiKey => "trello",
            Self::AsanaPersonalToken => "asana",
            Self::NotionIntegrationToken => "notion",
            Self::AirtableApiKey => "airtable",
            Self::ConfluentCloudApiKey => "confluent",
            Self::PagerDutyApiKey => "pagerduty",
            Self::ZendeskApiToken => "zendesk",
            Self::VaultToken => "vault",
            Self::SumoLogicAccessKey => "sumologic",
            Self::SplunkHecToken => "splunk",
            Self::GenericApiKey => "generic_api_key",
            Self::GenericSecret => "generic_secret",
            Self::PrivateKey => "private_key",
            Self::HighEntropy => "high_entropy",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Telegram => "Telegram Bot Token",
            Self::DiscordBot => "Discord Bot Token",
            Self::DiscordWebhook => "Discord Webhook URL",
            Self::SlackBot => "Slack Bot Token",
            Self::SlackWebhook => "Slack Webhook URL",
            Self::SlackUserToken => "Slack User Token",
            Self::AwsAccessKey => "AWS Access Key ID",
            Self::AwsSecretKey => "AWS Secret Access Key",
            Self::AwsMwsKey => "AWS MWS Auth Token",
            Self::GcpApiKey => "Google Cloud API Key",
            Self::GcpServiceAccount => "GCP Service Account Key",
            Self::AzureStorageKey => "Azure Storage Account Key",
            Self::AzureClientSecret => "Azure Client Secret",
            Self::DigitalOceanToken => "DigitalOcean PAT",
            Self::HerokuApiKey => "Heroku API Key",
            Self::AlibabaAccessKey => "Alibaba Cloud AccessKey",
            Self::GitHubPat => "GitHub PAT (Classic)",
            Self::GitHubFinePat => "GitHub PAT (Fine-grained)",
            Self::GitHubOAuthToken => "GitHub OAuth Access Token",
            Self::GitHubAppToken => "GitHub App Token",
            Self::GitLabPat => "GitLab Personal Access Token",
            Self::GitLabPipeline => "GitLab Pipeline Token",
            Self::BitbucketAppPassword => "Bitbucket App Password",
            Self::StripeLiveKey => "Stripe Live Secret Key",
            Self::StripeTestKey => "Stripe Test Secret Key",
            Self::StripeRestrictedKey => "Stripe Restricted API Key",
            Self::StripeWebhookSecret => "Stripe Webhook Secret",
            Self::PaypalClientSecret => "PayPal Client Secret",
            Self::SquareAccessToken => "Square Access Token",
            Self::SquareOAuth => "Square OAuth Secret",
            Self::BraintreeAccessToken => "Braintree Access Token",
            Self::CoinbaseApiKey => "Coinbase API Key",
            Self::PlaidClientId => "Plaid Client ID",
            Self::PlaidSecret => "Plaid Secret",
            Self::Auth0ManagementToken => "Auth0 Management API Token",
            Self::OktaApiToken => "Okta API Token",
            Self::FirebaseCloudMessaging => "Firebase Cloud Messaging Key",
            Self::JwtSecret => "JWT Secret / Bearer Token",
            Self::PrivateKeyPem => "PEM Private Key",
            Self::PrivateKeyRsa => "RSA Private Key",
            Self::SendgridApiKey => "SendGrid API Key",
            Self::MailgunApiKey => "Mailgun API Key",
            Self::MailchimpApiKey => "Mailchimp API Key",
            Self::TwilioApiKey => "Twilio API Key",
            Self::TwilioAccountSid => "Twilio Account SID",
            Self::PostmarkApiKey => "Postmark Server API Token",
            Self::CircleCiToken => "CircleCI API Token",
            Self::TravisCiToken => "Travis CI Token",
            Self::JenkinsToken => "Jenkins API Token",
            Self::NpmToken => "npm Access Token",
            Self::PypiToken => "PyPI API Token",
            Self::NugetApiKey => "NuGet API Key",
            Self::DockerHubToken => "Docker Hub Access Token",
            Self::MongoDbUri => "MongoDB Connection URI",
            Self::PostgresUri => "PostgreSQL Connection URI",
            Self::MysqlUri => "MySQL Connection URI",
            Self::RedisUri => "Redis Connection URI",
            Self::DatadogApiKey => "Datadog API Key",
            Self::SentryDsn => "Sentry DSN",
            Self::NewRelicKey => "New Relic API Key",
            Self::MixpanelToken => "Mixpanel Token",
            Self::AmplitudeApiKey => "Amplitude API Key",
            Self::CloudflareApiKey => "Cloudflare API Token",
            Self::CloudflareGlobalKey => "Cloudflare Global API Key",
            Self::FastlyApiKey => "Fastly API Key",
            Self::AlgoliaApiKey => "Algolia API Key",
            Self::AlgoliaAdminKey => "Algolia Admin API Key",
            Self::TwitterBearerToken => "Twitter/X Bearer Token",
            Self::TwitterApiKey => "Twitter/X API Key",
            Self::FacebookAccessToken => "Facebook Access Token",
            Self::LinkedInClientSecret => "LinkedIn Client Secret",
            Self::GoogleOAuthClientSecret => "Google OAuth Client Secret",
            Self::ShopifyAccessToken => "Shopify Access Token",
            Self::ShopifySharedSecret => "Shopify Shared Secret",
            Self::MapboxAccessToken => "Mapbox Access Token",
            Self::OpenAiApiKey => "OpenAI API Key",
            Self::AnthropicApiKey => "Anthropic API Key",
            Self::DropboxAccessToken => "Dropbox Access Token",
            Self::TrelloApiKey => "Trello API Key",
            Self::AsanaPersonalToken => "Asana Personal Access Token",
            Self::NotionIntegrationToken => "Notion Integration Token",
            Self::AirtableApiKey => "Airtable API Key",
            Self::ConfluentCloudApiKey => "Confluent Cloud API Key",
            Self::PagerDutyApiKey => "PagerDuty API Key",
            Self::ZendeskApiToken => "Zendesk API Token",
            Self::VaultToken => "HashiCorp Vault Token",
            Self::SumoLogicAccessKey => "Sumo Logic Access Key",
            Self::SplunkHecToken => "Splunk HEC Token",
            Self::GenericApiKey => "Generic API Key",
            Self::GenericSecret => "Generic Secret / Password",
            Self::PrivateKey => "Private Key (Generic)",
            Self::HighEntropy => "High-Entropy String",
        }
    }

    /// Parse a secret type from its string representation.
    pub fn from_str(s: &str) -> Self {
        match s {
            "telegram" => Self::Telegram,
            "discord_bot" => Self::DiscordBot,
            "discord_webhook" => Self::DiscordWebhook,
            "slack_bot" => Self::SlackBot,
            "slack_webhook" => Self::SlackWebhook,
            "slack_user" => Self::SlackUserToken,
            "aws_access_key" => Self::AwsAccessKey,
            "aws_secret_key" => Self::AwsSecretKey,
            "aws_mws" => Self::AwsMwsKey,
            "gcp_api_key" => Self::GcpApiKey,
            "gcp_service_account" => Self::GcpServiceAccount,
            "azure_storage" => Self::AzureStorageKey,
            "azure_client_secret" => Self::AzureClientSecret,
            "digitalocean" => Self::DigitalOceanToken,
            "heroku" => Self::HerokuApiKey,
            "alibaba" => Self::AlibabaAccessKey,
            "github_pat" => Self::GitHubPat,
            "github_fine_pat" => Self::GitHubFinePat,
            "github_oauth" => Self::GitHubOAuthToken,
            "github_app" => Self::GitHubAppToken,
            "gitlab_pat" => Self::GitLabPat,
            "gitlab_pipeline" => Self::GitLabPipeline,
            "bitbucket" => Self::BitbucketAppPassword,
            "stripe_live" => Self::StripeLiveKey,
            "stripe_test" => Self::StripeTestKey,
            "stripe_restricted" => Self::StripeRestrictedKey,
            "stripe_webhook" => Self::StripeWebhookSecret,
            "paypal" => Self::PaypalClientSecret,
            "square" => Self::SquareAccessToken,
            "square_oauth" => Self::SquareOAuth,
            "braintree" => Self::BraintreeAccessToken,
            "coinbase" => Self::CoinbaseApiKey,
            "plaid_client_id" => Self::PlaidClientId,
            "plaid_secret" => Self::PlaidSecret,
            "auth0" => Self::Auth0ManagementToken,
            "okta" => Self::OktaApiToken,
            "firebase_cm" => Self::FirebaseCloudMessaging,
            "jwt" => Self::JwtSecret,
            "pem_private_key" => Self::PrivateKeyPem,
            "rsa_private_key" => Self::PrivateKeyRsa,
            "sendgrid" => Self::SendgridApiKey,
            "mailgun" => Self::MailgunApiKey,
            "mailchimp" => Self::MailchimpApiKey,
            "twilio" => Self::TwilioApiKey,
            "twilio_sid" => Self::TwilioAccountSid,
            "postmark" => Self::PostmarkApiKey,
            "circleci" => Self::CircleCiToken,
            "travis" => Self::TravisCiToken,
            "jenkins" => Self::JenkinsToken,
            "npm" => Self::NpmToken,
            "pypi" => Self::PypiToken,
            "nuget" => Self::NugetApiKey,
            "dockerhub" => Self::DockerHubToken,
            "mongodb" => Self::MongoDbUri,
            "postgres" => Self::PostgresUri,
            "mysql" => Self::MysqlUri,
            "redis" => Self::RedisUri,
            "datadog" => Self::DatadogApiKey,
            "sentry" => Self::SentryDsn,
            "newrelic" => Self::NewRelicKey,
            "mixpanel" => Self::MixpanelToken,
            "amplitude" => Self::AmplitudeApiKey,
            "cloudflare" => Self::CloudflareApiKey,
            "cloudflare_global" => Self::CloudflareGlobalKey,
            "fastly" => Self::FastlyApiKey,
            "algolia" => Self::AlgoliaApiKey,
            "algolia_admin" => Self::AlgoliaAdminKey,
            "twitter_bearer" => Self::TwitterBearerToken,
            "twitter_api" => Self::TwitterApiKey,
            "facebook" => Self::FacebookAccessToken,
            "linkedin" => Self::LinkedInClientSecret,
            "google_oauth" => Self::GoogleOAuthClientSecret,
            "shopify" => Self::ShopifyAccessToken,
            "shopify_shared" => Self::ShopifySharedSecret,
            "mapbox" => Self::MapboxAccessToken,
            "openai" => Self::OpenAiApiKey,
            "anthropic" => Self::AnthropicApiKey,
            "dropbox" => Self::DropboxAccessToken,
            "trello" => Self::TrelloApiKey,
            "asana" => Self::AsanaPersonalToken,
            "notion" => Self::NotionIntegrationToken,
            "airtable" => Self::AirtableApiKey,
            "confluent" => Self::ConfluentCloudApiKey,
            "pagerduty" => Self::PagerDutyApiKey,
            "zendesk" => Self::ZendeskApiToken,
            "vault" => Self::VaultToken,
            "sumologic" => Self::SumoLogicAccessKey,
            "splunk" => Self::SplunkHecToken,
            "generic_api_key" => Self::GenericApiKey,
            "generic_secret" => Self::GenericSecret,
            "private_key" => Self::PrivateKey,
            "high_entropy" => Self::HighEntropy,
            _ => Self::GenericSecret,
        }
    }

    /// Severity rating 1-5 (5 = critical)
    pub fn severity(&self) -> u8 {
        match self {
            Self::AwsAccessKey | Self::AwsSecretKey => 5,
            Self::StripeLiveKey => 5,
            Self::PrivateKeyPem | Self::PrivateKeyRsa | Self::PrivateKey => 5,
            Self::MongoDbUri | Self::PostgresUri | Self::MysqlUri | Self::RedisUri => 5,
            Self::GcpServiceAccount | Self::AzureStorageKey => 5,
            Self::VaultToken => 5,
            Self::GitHubPat | Self::GitHubFinePat | Self::GitLabPat => 4,
            Self::Telegram | Self::DiscordBot | Self::SlackBot => 4,
            Self::Auth0ManagementToken | Self::OktaApiToken => 4,
            Self::SendgridApiKey | Self::TwilioApiKey => 4,
            Self::CoinbaseApiKey | Self::BraintreeAccessToken => 4,
            Self::DockerHubToken | Self::NpmToken | Self::PypiToken => 4,
            Self::OpenAiApiKey | Self::AnthropicApiKey => 3,
            Self::StripeTestKey => 2,
            Self::HighEntropy => 2,
            _ => 3,
        }
    }

    /// Emoji for this secret type
    pub fn emoji(&self) -> &'static str {
        match self {
            Self::Telegram => "\u{1f916}",            // 🤖
            Self::DiscordBot | Self::DiscordWebhook => "\u{1f3ae}", // 🎮
            Self::SlackBot | Self::SlackWebhook | Self::SlackUserToken => "\u{1f4ac}", // 💬
            Self::AwsAccessKey | Self::AwsSecretKey | Self::AwsMwsKey => "\u{2601}",   // ☁
            Self::GcpApiKey | Self::GcpServiceAccount => "\u{2601}", // ☁
            Self::AzureStorageKey | Self::AzureClientSecret => "\u{2601}", // ☁
            Self::StripeLiveKey | Self::StripeRestrictedKey | Self::StripeWebhookSecret => "\u{1f4b3}", // 💳
            Self::StripeTestKey => "\u{1f9ea}",        // 🧪
            Self::PaypalClientSecret | Self::SquareAccessToken | Self::SquareOAuth | Self::BraintreeAccessToken => "\u{1f4b0}", // 💰
            Self::CoinbaseApiKey => "\u{1fa99}",       // 🪙
            Self::GitHubPat | Self::GitHubFinePat | Self::GitHubOAuthToken | Self::GitHubAppToken => "\u{1f419}", // 🐙
            Self::GitLabPat | Self::GitLabPipeline => "\u{1f98a}", // 🦊
            Self::MongoDbUri | Self::PostgresUri | Self::MysqlUri | Self::RedisUri => "\u{1f5c4}", // 🗄
            Self::SendgridApiKey | Self::MailgunApiKey | Self::MailchimpApiKey | Self::PostmarkApiKey => "\u{1f4e7}", // 📧
            Self::TwilioApiKey | Self::TwilioAccountSid => "\u{1f4de}", // 📞
            Self::PrivateKeyPem | Self::PrivateKeyRsa | Self::PrivateKey => "\u{1f510}", // 🔐
            Self::OpenAiApiKey | Self::AnthropicApiKey => "\u{1f9e0}", // 🧠
            Self::VaultToken => "\u{1f512}",           // 🔒
            Self::SentryDsn | Self::DatadogApiKey | Self::NewRelicKey => "\u{1f4ca}", // 📊
            Self::DockerHubToken => "\u{1f433}",       // 🐳
            Self::NpmToken | Self::PypiToken | Self::NugetApiKey => "\u{1f4e6}", // 📦
            Self::ShopifyAccessToken | Self::ShopifySharedSecret => "\u{1f6d2}", // 🛒
            Self::MapboxAccessToken => "\u{1f5fa}",    // 🗺
            _ => "\u{1f511}",                          // 🔑
        }
    }
}

impl fmt::Display for SecretType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

/// A secret found by scanning.
#[derive(Debug, Clone, Serialize)]
pub struct FoundSecret {
    pub secret_type: SecretType,
    /// The raw secret value.
    pub value: String,
    /// Where the secret was found.
    pub source_url: Option<String>,
    pub source_repo: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<usize>,
    /// Surrounding context (a few lines around the match).
    pub context: Option<String>,
}

impl FoundSecret {
    /// Redacted display — first 8 chars + "..." + last 4 chars
    pub fn redacted_value(&self) -> String {
        let v = &self.value;
        if v.len() <= 16 {
            return format!("{}...", &v[..v.len().min(8)]);
        }
        format!("{}...{}", &v[..8], &v[v.len() - 4..])
    }

    /// Source display
    pub fn source_display(&self) -> String {
        if let Some(ref url) = self.source_url {
            url.clone()
        } else if let Some(ref file) = self.source_file {
            if let Some(line) = self.source_line {
                format!("{file}:{line}")
            } else {
                file.clone()
            }
        } else {
            "unknown".into()
        }
    }
}

