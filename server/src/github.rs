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
