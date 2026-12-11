//! GitHub Deployments status reporting via a GitHub App.
//!
//! Authenticates as a GitHub App by signing a short-lived RS256 JWT with the
//! app's private key, exchanging it for an installation access token (cached
//! in memory), and creating deployments and deployment statuses on GitHub.

use std::future::Future;
use std::time::Duration;

use deployer_config::GitHubAppConfig;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use crate::now;

const GITHUB_API_VERSION: &str = "2022-11-28";
const USER_AGENT: &str = "deployer";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// GitHub installation tokens live 1 hour; refresh 10 minutes before expiry.
const TOKEN_CACHE_TTL_SECS: u64 = 3000;
/// GitHub enforces a 140-character limit on deployment status descriptions.
const MAX_DESCRIPTION_LEN: usize = 140;

/// GitHub Deployments status state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentState {
    Queued,
    InProgress,
    Success,
    Failure,
    Inactive,
}

impl DeploymentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Inactive => "inactive",
        }
    }
}

/// Target metadata for creating a GitHub Deployment.
#[derive(Debug, Clone)]
pub struct DeploymentTarget<'a> {
    pub repo: &'a str,
    pub environment: &'a str,
    pub git_ref: &'a str,
    pub deploy_id: i64,
}

/// Reports deploy lifecycle events to GitHub. Replaced with a fake in tests.
pub trait DeploymentReporter: Send + Sync {
    fn create_deployment(
        &self,
        target: &DeploymentTarget<'_>,
        description: &str,
    ) -> impl Future<Output = Result<Option<u64>, String>> + Send;

    fn report_status(
        &self,
        repo: &str,
        github_deployment_id: u64,
        state: DeploymentState,
        description: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// No-op reporter used when `github:` is not configured or in tests that do not test GitHub.
#[derive(Debug, Default)]
pub struct NoopReporter;

impl DeploymentReporter for NoopReporter {
    async fn create_deployment(
        &self,
        _target: &DeploymentTarget<'_>,
        _description: &str,
    ) -> Result<Option<u64>, String> {
        Ok(None)
    }

    async fn report_status(
        &self,
        _repo: &str,
        _github_deployment_id: u64,
        _state: DeploymentState,
        _description: &str,
    ) -> Result<(), String> {
        Ok(())
    }
}

struct CachedToken {
    token: String,
    expires_at: u64,
}

/// Production GitHub Deployments reporter backed by a GitHub App.
pub struct GitHubReporter {
    app_id: u64,
    installation_id: u64,
    api_base: String,
    encoding_key: EncodingKey,
    client: reqwest::Client,
    token_cache: Mutex<Option<CachedToken>>,
}

#[derive(Serialize)]
struct AppJwtClaims {
    iss: String,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct AccessTokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct CreateDeploymentResponse {
    id: u64,
}

impl GitHubReporter {
    /// Constructs a reporter from validated `github:` configuration, reading the
    /// PEM private key from disk once at startup.
    pub fn from_config(cfg: &GitHubAppConfig) -> Result<Self, String> {
        let pem = std::fs::read_to_string(&cfg.private_key_path).map_err(|e| {
            format!(
                "cannot read GitHub App private key {}: {e}",
                cfg.private_key_path.display()
            )
        })?;
        let der = decode_rsa_pem_to_der(&pem)?;
        let encoding_key = EncodingKey::from_rsa_der(&der);
        Self::with_encoding_key(cfg, encoding_key)
    }

    /// Constructs a reporter from an already-parsed [`EncodingKey`] (useful for tests).
    pub fn with_encoding_key(
        cfg: &GitHubAppConfig,
        encoding_key: EncodingKey,
    ) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| format!("cannot build GitHub HTTP client: {e}"))?;
        Ok(Self {
            app_id: cfg.app_id,
            installation_id: cfg.installation_id,
            api_base: cfg.api_base.clone(),
            encoding_key,
            client,
            token_cache: Mutex::new(None),
        })
    }

    fn sign_app_jwt(&self, now_secs: u64) -> Result<String, String> {
        let claims = AppJwtClaims {
            iss: self.app_id.to_string(),
            iat: now_secs.saturating_sub(60),
            exp: now_secs.saturating_add(540),
        };
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key)
            .map_err(|e| format!("cannot sign GitHub App JWT: {e}"))
    }

    async fn installation_token(&self) -> Result<String, String> {
        let now_secs = now();
        let mut cache = self.token_cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && cached.expires_at > now_secs.saturating_add(60)
        {
            return Ok(cached.token.clone());
        }

        let jwt = self.sign_app_jwt(now_secs)?;
        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api_base, self.installation_id
        );
        let res = self
            .client
            .post(&url)
            .bearer_auth(&jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await
            .map_err(|e| format!("GitHub installation token request failed: {e}"))?;
        if !res.status().is_success() {
            let status = res.status();
            return Err(format!(
                "GitHub installation token request returned HTTP {status}"
            ));
        }
        let body: AccessTokenResponse = res
            .json()
            .await
            .map_err(|e| format!("invalid GitHub installation token response: {e}"))?;
        *cache = Some(CachedToken {
            token: body.token.clone(),
            expires_at: now_secs.saturating_add(TOKEN_CACHE_TTL_SECS),
        });
        Ok(body.token)
    }
}

fn decode_rsa_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let mut b64 = String::new();
    let mut in_body = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN RSA PRIVATE KEY-----" || trimmed == "-----BEGIN PRIVATE KEY-----"
        {
            in_body = true;
            continue;
        }
        if trimmed == "-----END RSA PRIVATE KEY-----" || trimmed == "-----END PRIVATE KEY-----" {
            break;
        }
        if in_body && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err("invalid GitHub App RSA PEM private key: missing PEM body".into());
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid GitHub App RSA PEM private key: {e}"))
}

fn clip_description(text: &str) -> String {
    text.chars().take(MAX_DESCRIPTION_LEN).collect()
}

/// Response returned by GitHub's `POST /app-manifests/{code}/conversions` API.
#[derive(Debug, Clone)]
pub struct ManifestConversion {
    pub id: u64,
    pub slug: String,
    pub name: String,
    pub html_url: String,
    pub pem: String,
    pub webhook_secret: Option<String>,
    pub owner_login: Option<String>,
}

/// Repository metadata returned by `GET /installation/repositories`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubRepoInfo {
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
}

/// Validates a single GitHub path segment (owner, repo, or manifest code).
pub fn is_valid_github_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn github_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("cannot build GitHub HTTP client: {e}"))
}

async fn fetch_installation_token(
    client: &reqwest::Client,
    api_base: &str,
    app_id: u64,
    installation_id: u64,
    pem: &str,
) -> Result<String, String> {
    let der = decode_rsa_pem_to_der(pem)?;
    let encoding_key = EncodingKey::from_rsa_der(&der);
    let now_secs = now();
    let claims = AppJwtClaims {
        iss: app_id.to_string(),
        iat: now_secs.saturating_sub(60),
        exp: now_secs.saturating_add(540),
    };
    let jwt = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
        .map_err(|e| format!("cannot sign GitHub App JWT: {e}"))?;
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/app/installations/{installation_id}/access_tokens");
    let res = client
        .post(&url)
        .bearer_auth(&jwt)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await
        .map_err(|e| format!("GitHub installation token request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitHub installation token request returned HTTP {}",
            res.status()
        ));
    }
    let body: AccessTokenResponse = res
        .json()
        .await
        .map_err(|e| format!("invalid GitHub installation token response: {e}"))?;
    Ok(body.token)
}

/// Exchanges a temporary GitHub App Manifest `code` for the newly created App credentials.
pub async fn exchange_app_manifest(
    api_base: &str,
    code: &str,
) -> Result<ManifestConversion, String> {
    if !is_valid_github_segment(code) {
        return Err("invalid GitHub manifest code".into());
    }
    let client = github_http_client()?;
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/app-manifests/{code}/conversions");
    let res = client
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await
        .map_err(|e| format!("GitHub manifest exchange failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitHub manifest exchange returned HTTP {}",
            res.status()
        ));
    }
    let val: serde_json::Value = res
        .json()
        .await
        .map_err(|e| format!("invalid GitHub manifest conversion JSON: {e}"))?;
    let id = val
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "GitHub manifest response missing app id".to_owned())?;
    let slug = val
        .get("slug")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let name = val
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Deployer")
        .to_owned();
    let html_url = val
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let pem = val
        .get("pem")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "GitHub manifest response missing PEM private key".to_owned())?
        .to_owned();
    let webhook_secret = val
        .get("webhook_secret")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let owner_login = val
        .get("owner")
        .and_then(|o| o.get("login"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(ManifestConversion {
        id,
        slug,
        name,
        html_url,
        pem,
        webhook_secret,
        owner_login,
    })
}

/// Returns the login of the account (user or organization) an installation of
/// this App lives on. Signed with the App's own key, so it also proves the
/// installation belongs to this App: GitHub answers 404 for anyone else's.
pub async fn installation_account(
    app_id: u64,
    installation_id: u64,
    pem: &str,
    api_base: &str,
) -> Result<String, String> {
    let der = decode_rsa_pem_to_der(pem)?;
    let encoding_key = EncodingKey::from_rsa_der(&der);
    let now_secs = now();
    let claims = AppJwtClaims {
        iss: app_id.to_string(),
        iat: now_secs.saturating_sub(60),
        exp: now_secs.saturating_add(540),
    };
    let jwt = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
        .map_err(|e| format!("cannot sign GitHub App JWT: {e}"))?;
    let client = github_http_client()?;
    let base = api_base.trim_end_matches('/');
    let res = client
        .get(format!("{base}/app/installations/{installation_id}"))
        .bearer_auth(&jwt)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await
        .map_err(|e| format!("GitHub installation request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitHub installation request returned HTTP {}",
            res.status()
        ));
    }
    let val: serde_json::Value = res
        .json()
        .await
        .map_err(|e| format!("invalid GitHub installation JSON: {e}"))?;
    val.get("account")
        .and_then(|a| a.get("login"))
        .and_then(serde_json::Value::as_str)
        .filter(|l| is_valid_github_segment(l))
        .map(str::to_owned)
        .ok_or_else(|| "GitHub installation has no account login".to_owned())
}

/// Lists repositories accessible to the connected GitHub App installation.
pub async fn list_installation_repos(
    app_id: u64,
    installation_id: u64,
    pem: &str,
    api_base: &str,
) -> Result<Vec<GitHubRepoInfo>, String> {
    let client = github_http_client()?;
    let token = fetch_installation_token(&client, api_base, app_id, installation_id, pem).await?;
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/installation/repositories?per_page=100");
    let res = client
        .get(&url)
        .bearer_auth(&token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await
        .map_err(|e| format!("GitHub repositories request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitHub repositories request returned HTTP {}",
            res.status()
        ));
    }
    let val: serde_json::Value = res
        .json()
        .await
        .map_err(|e| format!("invalid GitHub repositories JSON: {e}"))?;
    let mut repos = Vec::new();
    if let Some(arr) = val
        .get("repositories")
        .and_then(serde_json::Value::as_array)
    {
        for item in arr {
            let Some(full_name) = item.get("full_name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let default_branch = item
                .get("default_branch")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("main")
                .to_owned();
            let private = item
                .get("private")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            repos.push(GitHubRepoInfo {
                full_name: full_name.to_owned(),
                default_branch,
                private,
            });
        }
    }
    repos.sort_by(|a, b| a.full_name.cmp(&b.full_name));
    Ok(repos)
}

/// Lists branches for a repository accessible to the connected GitHub App installation.
pub async fn list_repo_branches(
    app_id: u64,
    installation_id: u64,
    pem: &str,
    api_base: &str,
    owner: &str,
    repo: &str,
) -> Result<Vec<String>, String> {
    if !is_valid_github_segment(owner) || !is_valid_github_segment(repo) {
        return Err("invalid GitHub owner or repository name".into());
    }
    let client = github_http_client()?;
    let token = fetch_installation_token(&client, api_base, app_id, installation_id, pem).await?;
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/repos/{owner}/{repo}/branches?per_page=100");
    let res = client
        .get(&url)
        .bearer_auth(&token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await
        .map_err(|e| format!("GitHub branches request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitHub branches request returned HTTP {}",
            res.status()
        ));
    }
    let arr: Vec<serde_json::Value> = res
        .json()
        .await
        .map_err(|e| format!("invalid GitHub branches JSON: {e}"))?;
    let branches: Vec<String> = arr
        .into_iter()
        .filter_map(|item| {
            item.get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    Ok(branches)
}

impl DeploymentReporter for GitHubReporter {
    async fn create_deployment(
        &self,
        target: &DeploymentTarget<'_>,
        description: &str,
    ) -> Result<Option<u64>, String> {
        let token = self.installation_token().await?;
        let url = format!("{}/repos/{}/deployments", self.api_base, target.repo);
        let payload = json!({
            "ref": target.git_ref,
            "environment": target.environment,
            "auto_merge": false,
            "required_contexts": [],
            "description": clip_description(description),
            "payload": { "deployer_id": target.deploy_id },
        });
        let res = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("GitHub create deployment failed: {e}"))?;
        if !res.status().is_success() {
            let status = res.status();
            return Err(format!("GitHub create deployment returned HTTP {status}"));
        }
        let created: CreateDeploymentResponse = res
            .json()
            .await
            .map_err(|e| format!("invalid GitHub create deployment response: {e}"))?;
        Ok(Some(created.id))
    }

    async fn report_status(
        &self,
        repo: &str,
        github_deployment_id: u64,
        state: DeploymentState,
        description: &str,
    ) -> Result<(), String> {
        let token = self.installation_token().await?;
        let url = format!(
            "{}/repos/{repo}/deployments/{github_deployment_id}/statuses",
            self.api_base
        );
        let payload = json!({
            "state": state.as_str(),
            "description": clip_description(description),
        });
        let res = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("GitHub deployment status request failed: {e}"))?;
        if !res.status().is_success() {
            let status = res.status();
            return Err(format!(
                "GitHub deployment status request returned HTTP {status}"
            ));
        }
        Ok(())
    }
}

/// Optional production reporter: active when `github:` is configured, no-op otherwise.
pub enum OptionalGitHubReporter {
    Disabled,
    Enabled(Box<GitHubReporter>),
}

impl OptionalGitHubReporter {
    pub fn from_config(cfg: Option<&GitHubAppConfig>) -> Result<Self, String> {
        match cfg {
            Some(c) => Ok(Self::Enabled(Box::new(GitHubReporter::from_config(c)?))),
            None => Ok(Self::Disabled),
        }
    }
}

impl DeploymentReporter for OptionalGitHubReporter {
    async fn create_deployment(
        &self,
        target: &DeploymentTarget<'_>,
        description: &str,
    ) -> Result<Option<u64>, String> {
        match self {
            Self::Disabled => Ok(None),
            Self::Enabled(r) => r.create_deployment(target, description).await,
        }
    }

    async fn report_status(
        &self,
        repo: &str,
        github_deployment_id: u64,
        state: DeploymentState,
        description: &str,
    ) -> Result<(), String> {
        match self {
            Self::Disabled => Ok(()),
            Self::Enabled(r) => {
                r.report_status(repo, github_deployment_id, state, description)
                    .await
            }
        }
    }
}

// --- Inbound GitHub `deployment` webhook trigger ---------------------------

const WEBHOOK_DELIVERY_TTL_SECS: u64 = 86_400;

#[derive(Deserialize)]
struct WebhookPayload {
    #[serde(default)]
    action: Option<String>,
    repository: WebhookRepo,
    deployment: WebhookDeployment,
    #[serde(default)]
    sender: Option<WebhookUser>,
}

#[derive(Deserialize)]
struct WebhookRepo {
    full_name: String,
}

#[derive(Deserialize)]
struct WebhookDeployment {
    id: u64,
    environment: String,
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    creator: Option<WebhookUser>,
}

#[derive(Deserialize)]
struct WebhookUser {
    login: String,
}

/// Handles `POST /v1/webhooks/github` with HMAC-SHA256 verification, delivery
/// replay protection, and centralized authorization in `deployer-policy`.
pub(crate) async fn webhook_handler<B: crate::Backends>(
    axum::extract::State(app): axum::extract::State<std::sync::Arc<crate::App<B>>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use deployer_policy::{GitHubDeploymentEvent, authorize_github_deployment};
    use deployer_store::{Denial, NewDeploy};
    use subtle::ConstantTimeEq as _;

    let secrets = app.effective_github_webhook_secrets();
    if secrets.is_empty() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    }
    if let Err(retry) = app
        .rate_limiter
        .check("webhook:github", app.rate_limits.github_webhook)
    {
        tracing::warn!("GitHub webhook rate limit exceeded");
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many requests" })),
        )
            .into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(
            &crate::ratelimit::retry_after_secs(retry).to_string(),
        ) {
            res.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        return res;
    }

    let provided_sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("sha256="));
    let sig_ok = provided_sig.is_some_and(|sig| {
        secrets.iter().any(|secret| {
            let expected_sig = crate::notify::hmac_sha256_hex(secret, &body);
            bool::from(sig.as_bytes().ct_eq(expected_sig.as_bytes()))
        })
    });
    if !sig_ok {
        tracing::warn!("GitHub webhook rejected: invalid signature");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let event_type = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if event_type == "ping" {
        return (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    }
    if !matches!(event_type, "deployment" | "release" | "push") {
        return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
    }

    let Some(delivery) = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 128 && !d.chars().any(char::is_control))
        .map(str::to_owned)
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing or invalid delivery id" })),
        )
            .into_response();
    };

    let now_secs = now();
    let delivery_for_store = delivery.clone();
    let first_delivery = match app
        .with_store(move |s| {
            s.consume_token(
                "github-webhook",
                &delivery_for_store,
                crate::db_time(now_secs.saturating_add(WEBHOOK_DELIVERY_TTL_SECS)),
                crate::db_time(now_secs),
            )
        })
        .await
    {
        Ok(ok) => ok,
        Err(e) => {
            tracing::error!(error = %e, "cannot record GitHub webhook delivery");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "internal error" })),
            )
                .into_response();
        }
    };
    if !first_delivery {
        tracing::warn!(%delivery, "duplicate GitHub webhook delivery rejected");
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "duplicate delivery" })),
        )
            .into_response();
    }

    if event_type == "release" || event_type == "push" {
        return handle_ref_webhook(app, event_type, &delivery, &body, now_secs).await;
    }

    let payload: WebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            tracing::info!(error = %e, "malformed GitHub deployment webhook payload");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid payload" })),
            )
                .into_response();
        }
    };
    if payload.action.as_deref().is_some_and(|a| a != "created") {
        return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
    }

    let creator = payload
        .deployment
        .creator
        .or(payload.sender)
        .map(|u| u.login)
        .unwrap_or_default();

    let config = app.config();
    let grant = match authorize_github_deployment(
        &config,
        &GitHubDeploymentEvent {
            repo: &payload.repository.full_name,
            environment: &payload.deployment.environment,
            git_ref: &payload.deployment.git_ref,
            creator: &creator,
        },
    ) {
        Ok(grant) => grant,
        Err(denial) => {
            tracing::warn!(
                repo = %payload.repository.full_name,
                environment = %payload.deployment.environment,
                creator = %creator,
                reason = %denial,
                "GitHub deployment webhook denied"
            );
            let clip = |s: &str| s.chars().take(128).collect::<String>();
            let repo = clip(&payload.repository.full_name);
            let env = clip(&payload.deployment.environment);
            let git_ref = clip(&payload.deployment.git_ref);
            let sub = clip(&creator);
            let reason = denial.to_string();
            let _ = app
                .with_store(move |s| {
                    s.record_denial(&Denial {
                        at: crate::db_time(now_secs),
                        issuer: "github-webhook",
                        subject: (!sub.is_empty()).then_some(sub.as_str()),
                        project: &repo,
                        environment: &env,
                        version: Some(&git_ref),
                        reason: &reason,
                    })
                })
                .await;
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response();
        }
    };

    let project = grant.project.to_string();
    let environment = grant.environment.to_string();
    let version = payload.deployment.git_ref;
    let gh_deployment_id = payload.deployment.id;
    let audit_claims = json!({
        "github_delivery": delivery,
        "github_deployment_id": gh_deployment_id,
        "github_repo": payload.repository.full_name,
        "github_creator": creator,
    });

    let id = {
        let (project, environment, version, creator) = (
            project.clone(),
            environment.clone(),
            version.clone(),
            creator.clone(),
        );
        match app
            .with_store(move |s| {
                s.create_deploy(&NewDeploy {
                    project: &project,
                    environment: &environment,
                    version: &version,
                    issuer: "github-webhook",
                    subject: (!creator.is_empty()).then_some(creator.as_str()),
                    claims: &audit_claims,
                    requested_at: crate::db_time(now_secs),
                })
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create deploy from GitHub webhook");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "internal error" })),
                )
                    .into_response();
            }
        }
    };

    tracing::info!(
        deploy = id,
        github_deployment = gh_deployment_id,
        %project,
        %environment,
        %version,
        %creator,
        "deploy accepted via GitHub webhook"
    );

    let actor = if creator.is_empty() {
        "github-webhook".to_owned()
    } else {
        creator
    };
    let dep_trigger = crate::TriggerContext {
        kind: "github_deployment".into(),
        tag: None,
        branch: None,
        sha: crate::TriggerContext::clean(payload.deployment.sha.as_deref()),
        repo: crate::TriggerContext::clean(Some(&payload.repository.full_name)),
    };
    tokio::spawn(crate::pipeline::run(
        std::sync::Arc::clone(&app),
        crate::pipeline::Accepted {
            id,
            project,
            environment,
            version,
            actor,
            trigger: dep_trigger,
            pinned_digest: None,
            github_deployment_id: Some(gh_deployment_id),
        },
    ));

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "id": id,
            "status": "queued",
            "url": format!("/v1/deploys/{id}"),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ReleaseWebhookPayload {
    action: String,
    release: ReleaseObject,
    repository: WebhookRepo,
    sender: Option<WebhookUser>,
}

#[derive(Deserialize)]
struct ReleaseObject {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    target_commitish: Option<String>,
}

#[derive(Deserialize)]
struct PushWebhookPayload {
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    deleted: bool,
    repository: WebhookRepo,
    sender: Option<WebhookUser>,
}

async fn handle_ref_webhook<B: crate::Backends>(
    app: std::sync::Arc<crate::App<B>>,
    event_type: &str,
    delivery: &str,
    body: &[u8],
    now_secs: u64,
) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use deployer_policy::authorize_github_ref_event;
    use deployer_store::{Denial, NewDeploy};

    let (repo, version_ref, actor, issuer, is_branch_push, trigger_ctx) = if event_type == "release"
    {
        let payload: ReleaseWebhookPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid payload" })),
                )
                    .into_response();
            }
        };
        if payload.action != "published" || payload.release.draft {
            return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
        }
        let ctx = crate::TriggerContext {
            kind: "github_release".into(),
            tag: crate::TriggerContext::clean(Some(&payload.release.tag_name)),
            branch: crate::TriggerContext::clean(payload.release.target_commitish.as_deref()),
            sha: None,
            repo: crate::TriggerContext::clean(Some(&payload.repository.full_name)),
        };
        (
            payload.repository.full_name,
            payload.release.tag_name,
            payload.sender.map(|u| u.login).unwrap_or_default(),
            "github-release",
            false,
            ctx,
        )
    } else {
        let payload: PushWebhookPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid payload" })),
                )
                    .into_response();
            }
        };
        if payload.deleted {
            return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
        }
        let sha = crate::TriggerContext::clean(payload.after.as_deref());
        let repo_clean = crate::TriggerContext::clean(Some(&payload.repository.full_name));
        if let Some(tag) = payload.git_ref.strip_prefix("refs/tags/") {
            let ctx = crate::TriggerContext {
                kind: "github_push".into(),
                tag: crate::TriggerContext::clean(Some(tag)),
                branch: None,
                sha,
                repo: repo_clean,
            };
            (
                payload.repository.full_name,
                tag.to_owned(),
                payload.sender.map(|u| u.login).unwrap_or_default(),
                "github-tag",
                false,
                ctx,
            )
        } else if let Some(branch) = payload.git_ref.strip_prefix("refs/heads/") {
            let ctx = crate::TriggerContext {
                kind: "github_push".into(),
                tag: None,
                branch: crate::TriggerContext::clean(Some(branch)),
                sha,
                repo: repo_clean,
            };
            (
                payload.repository.full_name,
                branch.to_owned(),
                payload.sender.map(|u| u.login).unwrap_or_default(),
                "github-branch",
                true,
                ctx,
            )
        } else {
            return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
        }
    };

    let config = app.config();
    let grants = match authorize_github_ref_event(&config, &repo, &version_ref, &actor) {
        Ok(g) => g,
        Err(denial) => {
            if is_branch_push {
                return (StatusCode::OK, Json(json!({ "ignored": true }))).into_response();
            }
            tracing::warn!(%repo, version = %version_ref, %actor, reason = %denial, "GitHub {event_type} webhook denied");
            let repo_c: String = repo.chars().take(128).collect();
            let tag_c: String = version_ref.chars().take(128).collect();
            let actor_c: String = actor.chars().take(128).collect();
            let reason = denial.to_string();
            let _ = app
                .with_store(move |s| {
                    s.record_denial(&Denial {
                        at: crate::db_time(now_secs),
                        issuer,
                        subject: (!actor_c.is_empty()).then_some(actor_c.as_str()),
                        project: &repo_c,
                        environment: "*",
                        version: Some(&tag_c),
                        reason: &reason,
                    })
                })
                .await;
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response();
        }
    };

    let mut deploy_ids = Vec::with_capacity(grants.len());
    for grant in grants {
        let project = grant.project.to_string();
        let environment = grant.environment.to_string();
        let version = version_ref.clone();
        let actor_clone = actor.clone();
        let audit_claims = json!({
            "github_delivery": delivery,
            "github_event": event_type,
            "github_repo": repo,
            "github_actor": actor,
            "trigger": trigger_ctx.to_json(),
        });
        let (p_s, e_s, v_s, a_s) = (
            project.clone(),
            environment.clone(),
            version.clone(),
            actor_clone.clone(),
        );
        let id = match app
            .with_store(move |s| {
                s.create_deploy(&NewDeploy {
                    project: &p_s,
                    environment: &e_s,
                    version: &v_s,
                    issuer,
                    subject: (!a_s.is_empty()).then_some(a_s.as_str()),
                    claims: &audit_claims,
                    requested_at: crate::db_time(now_secs),
                })
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create deploy from GitHub {event_type} webhook");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "internal error" })),
                )
                    .into_response();
            }
        };
        tokio::spawn(crate::pipeline::run(
            std::sync::Arc::clone(&app),
            crate::pipeline::Accepted {
                id,
                project,
                environment,
                version,
                actor: actor_clone,
                trigger: trigger_ctx.clone(),
                pinned_digest: None,
                github_deployment_id: None,
            },
        ));
        deploy_ids.push(id);
    }

    (
        StatusCode::ACCEPTED,
        Json(json!({ "ids": deploy_ids, "status": "queued" })),
    )
        .into_response()
}
