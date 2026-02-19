use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "secret-exposer",
    about = "Continuous OSINT secret scanner with responsible disclosure",
    version,
    author
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Path to TOML config file
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Path to SQLite database
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,

    /// Enable verbose (debug) logging
    #[arg(long, short, global = true, default_value_t = false)]
    pub verbose: bool,

    /// Suppress all output except errors
    #[arg(long, short, global = true, default_value_t = false)]
    pub quiet: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Scan for exposed secrets (GitHub, local files)
    Scan(ScanArgs),
    /// Send disclosure messages via exposed Telegram bot tokens
    Expose(ExposeArgs),
    /// Generate reports from collected data
    Report(ReportArgs),
    /// Manage the token database
    Tokens(TokensArgs),
}

// ─── Scan ────────────────────────────────────────────────────

#[derive(Debug, Clone, ValueEnum)]
pub enum ScanSource {
    Github,
    Local,
    All,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum SecretTypeFilter {
    All,
    Telegram,
    Aws,
    Gcp,
    Azure,
    GithubPat,
    Gitlab,
    Bitbucket,
    Slack,
    Discord,
    Stripe,
    Paypal,
    Square,
    Braintree,
    Coinbase,
    Plaid,
    Sendgrid,
    Mailgun,
    Mailchimp,
    Twilio,
    Npm,
    Pypi,
    Docker,
    Mongodb,
    Postgres,
    Mysql,
    Redis,
    Datadog,
    Sentry,
    Cloudflare,
    Openai,
    Anthropic,
    Shopify,
    Mapbox,
    Facebook,
    Twitter,
    Heroku,
    Digitalocean,
    Auth0,
    Okta,
    Firebase,
    Jwt,
    PrivateKey,
    Vault,
    Notion,
    Dropbox,
    Pagerduty,
    Splunk,
    Generic,
}

impl SecretTypeFilter {
    /// Convert to a database type filter string. Returns None for All.
    pub fn as_db_filter(&self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Telegram => Some("telegram"),
            Self::Aws => Some("aws"),
            Self::Gcp => Some("gcp"),
            Self::Azure => Some("azure"),
            Self::GithubPat => Some("github_pat"),
            Self::Gitlab => Some("gitlab"),
            Self::Bitbucket => Some("bitbucket"),
            Self::Slack => Some("slack"),
            Self::Discord => Some("discord"),
            Self::Stripe => Some("stripe"),
            Self::Paypal => Some("paypal"),
            Self::Square => Some("square"),
            Self::Braintree => Some("braintree"),
            Self::Coinbase => Some("coinbase"),
            Self::Plaid => Some("plaid"),
            Self::Sendgrid => Some("sendgrid"),
            Self::Mailgun => Some("mailgun"),
            Self::Mailchimp => Some("mailchimp"),
            Self::Twilio => Some("twilio"),
            Self::Npm => Some("npm"),
            Self::Pypi => Some("pypi"),
            Self::Docker => Some("dockerhub"),
            Self::Mongodb => Some("mongodb"),
            Self::Postgres => Some("postgres"),
            Self::Mysql => Some("mysql"),
            Self::Redis => Some("redis"),
            Self::Datadog => Some("datadog"),
            Self::Sentry => Some("sentry"),
            Self::Cloudflare => Some("cloudflare"),
            Self::Openai => Some("openai"),
            Self::Anthropic => Some("anthropic"),
            Self::Shopify => Some("shopify"),
            Self::Mapbox => Some("mapbox"),
            Self::Facebook => Some("facebook"),
            Self::Twitter => Some("twitter"),
            Self::Heroku => Some("heroku"),
            Self::Digitalocean => Some("digitalocean"),
            Self::Auth0 => Some("auth0"),
            Self::Okta => Some("okta"),
            Self::Firebase => Some("firebase"),
            Self::Jwt => Some("jwt"),
            Self::PrivateKey => Some("private_key"),
            Self::Vault => Some("vault"),
            Self::Notion => Some("notion"),
            Self::Dropbox => Some("dropbox"),
            Self::Pagerduty => Some("pagerduty"),
            Self::Splunk => Some("splunk"),
            Self::Generic => Some("generic"),
        }
    }
}

#[derive(Parser, Debug)]
pub struct ScanArgs {
    /// Scan source
    #[arg(long, short, default_value = "github")]
    pub source: ScanSource,

    /// Local directory to scan (used with --source local)
    #[arg(long)]
    pub path: Option<PathBuf>,

    /// Scan git history for secrets
    #[arg(long, default_value_t = false)]
    pub git_history: bool,

    /// Run continuously in a loop
    #[arg(long, short, default_value_t = false)]
    pub continuous: bool,

    /// Interval between scan rounds (e.g. 30s, 5m, 1h)
    #[arg(long, short, default_value = "5m")]
    pub interval: String,

    /// Secret types to scan for
    #[arg(long, short = 't', default_value = "all")]
    pub secret_type: SecretTypeFilter,

    /// Dry run — find secrets but don't notify
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Auto-notify discovered secrets without prompting
    #[arg(long, default_value_t = false)]
    pub auto_notify: bool,

    /// Number of concurrent tasks
    #[arg(long, default_value_t = 10)]
    pub concurrency: usize,
}

// ─── Expose ──────────────────────────────────────────────────

#[derive(Parser, Debug)]
pub struct ExposeArgs {
    /// Token file (one per line, optional | source)
    #[arg(long, short)]
    pub tokens: Option<PathBuf>,

    /// Message file (HTML) — uses default if not specified
    #[arg(long, short)]
    pub message: Option<PathBuf>,

    /// Additional chat IDs to target (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub chat_ids: Vec<i64>,

    /// Dry run — validate and discover but don't send
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Number of times to send (0 = infinite)
    #[arg(long, default_value_t = 1)]
    pub repeat: u32,

    /// Interval between send rounds (e.g. 30s, 5m, 1h)
    #[arg(long, default_value = "60s")]
    pub interval: String,

    /// Proxy URL (http:// or socks5://)
    #[arg(long)]
    pub proxy: Option<String>,

    /// Number of concurrent sends
    #[arg(long, default_value_t = 10)]
    pub concurrency: usize,
}

// ─── Report ──────────────────────────────────────────────────

#[derive(Debug, Clone, ValueEnum)]
pub enum ReportFormat {
    Json,
    Html,
}

#[derive(Parser, Debug)]
pub struct ReportArgs {
    /// Report format
    #[arg(long, short, default_value = "json")]
    pub format: ReportFormat,

    /// Output file path
    #[arg(long, short)]
    pub output: PathBuf,

    /// Only include data since this date (YYYY-MM-DD)
    #[arg(long)]
    pub since: Option<String>,

    /// Filter by secret type
    #[arg(long, default_value = "all")]
    pub secret_type: SecretTypeFilter,
}

// ─── Tokens ──────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
pub enum TokensCommand {
    /// List all stored tokens
    List {
        /// Filter by secret type
        #[arg(long, default_value = "all")]
        secret_type: SecretTypeFilter,

        /// Filter by status (active, revoked, notified)
        #[arg(long)]
        status: Option<String>,
    },
    /// Import tokens from a file
    Import {
        /// Token file (one per line, optional | source)
        file: PathBuf,
    },
    /// Export tokens to stdout
    Export {
        /// Filter by secret type
        #[arg(long, default_value = "all")]
        secret_type: SecretTypeFilter,
    },
    /// Remove revoked/invalid tokens
    Prune,
}

#[derive(Parser, Debug)]
pub struct TokensArgs {
    #[command(subcommand)]
    pub command: TokensCommand,
}
