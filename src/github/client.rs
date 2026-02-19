use anyhow::{Context, Result};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::Deserialize;

use super::auth::PatPool;

/// Low-level GitHub API client with rate-limit tracking.
pub struct GitHubClient {
    http: reqwest::Client,
    pub pat_pool: PatPool,
}

#[derive(Debug, Deserialize)]
pub struct SearchCodeResponse {
    pub total_count: u64,
    pub incomplete_results: bool,
    pub items: Vec<SearchCodeItem>,
}

#[derive(Debug, Deserialize)]
pub struct SearchCodeItem {
    pub name: String,
    pub path: String,
    pub sha: String,
    pub url: String,       // API URL for the file
    pub html_url: String,  // Browser URL
    pub repository: SearchRepoInfo,
    #[serde(default)]
    pub text_matches: Vec<TextMatch>,
}

#[derive(Debug, Deserialize)]
pub struct SearchRepoInfo {
    pub id: u64,
    pub full_name: String,
    pub html_url: String,
    #[serde(rename = "private")]
    pub is_private: bool,
}

#[derive(Debug, Deserialize)]
pub struct TextMatch {
    pub fragment: String,
    pub matches: Vec<TextMatchDetail>,
}

#[derive(Debug, Deserialize)]
pub struct TextMatchDetail {
    pub text: String,
    pub indices: Vec<u64>,
}

#[derive(Debug, Deserialize)]
pub struct FileContent {
    pub content: Option<String>,
    pub encoding: Option<String>,
    pub size: u64,
}

impl GitHubClient {
    pub fn new(pat_pool: PatPool, proxy_url: Option<&str>) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .user_agent("secret-exposer/0.1 (responsible-disclosure-tool)");

        if let Some(proxy) = proxy_url {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }

        let http = builder.build()?;

        Ok(Self { http, pat_pool })
    }

    /// Build auth headers for a request.
    async fn headers(&self) -> Result<(HeaderMap, String)> {
        let token = self
            .pat_pool
            .next()
            .await
            .context("No GitHub PATs available")?
            .to_string();

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}"))?,
        );
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.github.text-match+json"),
        );
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("secret-exposer/0.1"),
        );

        Ok((headers, token))
    }

    /// Update rate limit tracking from response headers.
    async fn track_limits(&self, token: &str, headers: &reqwest::header::HeaderMap) {
        let remaining = headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(30);

        let reset = headers
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);

        self.pat_pool.update_limits(token, remaining, reset).await;

        if remaining < 3 {
            tracing::warn!("GitHub rate limit low: {remaining} remaining for PAT {}", &token[..8]);
        }
    }

    /// Search code on GitHub.
    pub async fn search_code(
        &self,
        query: &str,
        page: u32,
        per_page: u32,
    ) -> Result<SearchCodeResponse> {
        let (headers, token) = self.headers().await?;

        let resp = self
            .http
            .get("https://api.github.com/search/code")
            .headers(headers)
            .query(&[
                ("q", query),
                ("page", &page.to_string()),
                ("per_page", &per_page.to_string()),
                ("sort", "indexed"),
                ("order", "desc"),
            ])
            .send()
            .await?;

        self.track_limits(&token, resp.headers()).await;

        let status = resp.status();
        if status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(60);

            tracing::warn!("Rate limited ({status}). Sleeping {retry_after}s...");
            tokio::time::sleep(std::time::Duration::from_secs(retry_after)).await;

            // Return empty results — caller will retry on next cycle
            return Ok(SearchCodeResponse {
                total_count: 0,
                incomplete_results: true,
                items: vec![],
            });
        }

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("GitHub search failed ({status}): {body}");
        }

        let body: SearchCodeResponse = resp.json().await?;
        Ok(body)
    }

    /// Fetch the full content of a file from a repository.
    pub async fn get_file_content(
        &self,
        owner_repo: &str,
        path: &str,
    ) -> Result<String> {
        let (headers, token) = self.headers().await?;

        let url = format!("https://api.github.com/repos/{owner_repo}/contents/{path}");
        let resp = self.http.get(&url).headers(headers).send().await?;

        self.track_limits(&token, resp.headers()).await;

        if !resp.status().is_success() {
            anyhow::bail!(
                "Failed to fetch {owner_repo}/{path}: {}",
                resp.status()
            );
        }

        let file: FileContent = resp.json().await?;

        match (file.content, file.encoding.as_deref()) {
            (Some(content), Some("base64")) => {
                // GitHub base64 content has newlines embedded
                let cleaned = content.replace('\n', "");
                let bytes = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &cleaned,
                )?;
                Ok(String::from_utf8_lossy(&bytes).to_string())
            }
            (Some(content), _) => Ok(content),
            (None, _) => anyhow::bail!("File content is empty for {owner_repo}/{path}"),
        }
    }

    /// Create an issue on a GitHub repository.
    pub async fn create_issue(
        &self,
        owner_repo: &str,
        title: &str,
        body: &str,
        labels: &[&str],
    ) -> Result<String> {
        let (headers, token) = self.headers().await?;

        let url = format!("https://api.github.com/repos/{owner_repo}/issues");

        let payload = serde_json::json!({
            "title": title,
            "body": body,
            "labels": labels,
        });

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(&payload)
            .send()
            .await?;

        self.track_limits(&token, resp.headers()).await;

        if !resp.status().is_success() {
            let status = resp.status();
            let body_text = resp.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create issue on {owner_repo}: {status} — {body_text}");
        }

        let issue: serde_json::Value = resp.json().await?;
        let issue_url = issue["html_url"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        Ok(issue_url)
    }
}
