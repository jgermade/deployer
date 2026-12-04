//! Configuration schema v0. Every struct rejects unknown fields so that typos
//! (e.g. `alow:`) fail loudly instead of silently weakening a rule.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::types::{Name, VersionPattern};

/// Default maximum age of an OIDC token, measured from its `iat` claim.
const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 300;

/// Default lifetime of an admin session (8 hours).
const DEFAULT_ADMIN_SESSION_TTL_SECS: u64 = 28_800;

/// Default SMTP submission port.
const DEFAULT_SMTP_PORT: u16 = 587;

/// Default GitHub REST API base URL.
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    /// Optional admin panel configuration. When omitted, the admin panel is disabled.
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    /// Optional GitHub App configuration for reporting GitHub Deployments statuses.
    #[serde(default)]
    pub github: Option<GitHubAppConfig>,
    /// Optional outbound notification destinations (webhooks / Slack).
    #[serde(default)]
    pub notifications: Vec<Notification>,
    /// Trusted OIDC issuers, referenced by name from allow rules.
    pub issuers: BTreeMap<Name, Issuer>,
    pub projects: BTreeMap<Name, Project>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEvent {
    Succeeded,
    Failed,
    Canceled,
}

impl NotificationEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
        }
    }
}

fn default_notification_events() -> Vec<NotificationEvent> {
    vec![NotificationEvent::Succeeded, NotificationEvent::Failed]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Notification {
    /// Generic JSON webhook with optional HMAC-SHA256 signature (`X-Deployer-Signature-256`).
    Webhook {
        url: String,
        #[serde(default)]
        secret_env: Option<String>,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
    /// Slack Incoming Webhook (`{"text": "..."}`).
    Slack {
        url: String,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubAppConfig {
    /// Numeric GitHub App ID.
    pub app_id: u64,
    /// Numeric GitHub App installation ID.
    pub installation_id: u64,
    /// Absolute path to the GitHub App's PEM-encoded RSA private key.
    pub private_key_path: PathBuf,
    /// GitHub REST API base URL (defaults to `https://api.github.com`).
    #[serde(default = "default_github_api_base")]
    pub api_base: String,
}

fn default_github_api_base() -> String {
    DEFAULT_GITHUB_API_BASE.to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Public origin URL where the admin panel is served (e.g. `https://deploy.example.com`).
    /// Used as the WebAuthn RP origin and RP ID (host), and controls the cookie `Secure` flag.
    pub public_url: String,
    /// Email addresses allowed to sign in to the admin panel (matched case-insensitively).
    pub emails: Vec<String>,
    /// Admin session lifetime in seconds. Defaults to 28800 (8 hours).
    #[serde(default = "default_admin_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// SMTP relay used to deliver one-time login codes.
    pub smtp: SmtpConfig,
}

impl AdminConfig {
    /// Hostname portion of `public_url`, used as the WebAuthn Relying Party ID.
    pub fn rp_id(&self) -> &str {
        let without_scheme = self
            .public_url
            .strip_prefix("https://")
            .or_else(|| self.public_url.strip_prefix("http://"))
            .unwrap_or(&self.public_url);
        without_scheme.split(':').next().unwrap_or(without_scheme)
    }

    /// Whether `public_url` uses HTTPS (and therefore cookies must set `Secure`).
    pub fn is_https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

fn default_admin_session_ttl_secs() -> u64 {
    DEFAULT_ADMIN_SESSION_TTL_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// SMTP relay hostname or IPv4 address.
    pub host: String,
    /// SMTP port (defaults to 587).
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// Sender address used in the `From` header.
    pub from: String,
    /// Optional SMTP authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Name of the environment variable holding the SMTP password.
    /// Secrets are never stored in the configuration file.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Transport security mode (`starttls`, `tls`, or `none`). Defaults to `starttls`.
    #[serde(default)]
    pub tls: SmtpTls,
}

fn default_smtp_port() -> u16 {
    DEFAULT_SMTP_PORT
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    #[default]
    Starttls,
    Tls,
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubAppConfig {
    /// Numeric GitHub App ID.
    pub app_id: u64,
    /// Numeric GitHub App installation ID.
    pub installation_id: u64,
    /// Absolute path to the GitHub App's PEM-encoded RSA private key.
    pub private_key_path: PathBuf,
    /// GitHub REST API base URL (defaults to `https://api.github.com`).
    #[serde(default = "default_github_api_base")]
    pub api_base: String,
}

fn default_github_api_base() -> String {
    DEFAULT_GITHUB_API_BASE.to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Public origin URL where the admin panel is served (e.g. `https://deploy.example.com`).
    /// Used as the WebAuthn RP origin and RP ID (host), and controls the cookie `Secure` flag.
    pub public_url: String,
    /// Email addresses allowed to sign in to the admin panel (matched case-insensitively).
    pub emails: Vec<String>,
    /// Admin session lifetime in seconds. Defaults to 28800 (8 hours).
    #[serde(default = "default_admin_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// SMTP relay used to deliver one-time login codes.
    pub smtp: SmtpConfig,
}

impl AdminConfig {
    /// Hostname portion of `public_url`, used as the WebAuthn Relying Party ID.
    pub fn rp_id(&self) -> &str {
        let without_scheme = self
            .public_url
            .strip_prefix("https://")
            .or_else(|| self.public_url.strip_prefix("http://"))
            .unwrap_or(&self.public_url);
        without_scheme.split(':').next().unwrap_or(without_scheme)
    }

    /// Whether `public_url` uses HTTPS (and therefore cookies must set `Secure`).
    pub fn is_https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

fn default_admin_session_ttl_secs() -> u64 {
    DEFAULT_ADMIN_SESSION_TTL_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// SMTP relay hostname or IPv4 address.
    pub host: String,
    /// SMTP port (defaults to 587).
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// Sender address used in the `From` header.
    pub from: String,
    /// Optional SMTP authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Name of the environment variable holding the SMTP password.
    /// Secrets are never stored in the configuration file.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Transport security mode (`starttls`, `tls`, or `none`). Defaults to `starttls`.
    #[serde(default)]
    pub tls: SmtpTls,
}

fn default_smtp_port() -> u16 {
    DEFAULT_SMTP_PORT
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    #[default]
    Starttls,
    Tls,
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the HTTP API listens on.
    pub listen: SocketAddr,
    /// SQLite database holding the audit log and deploy history.
    pub database: PathBuf,
    /// Absolute path of the `cosign` binary. Never looked up through `PATH`.
    pub cosign_binary: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    /// Issuer URL; must equal the token's `iss` claim. `https://` only.
    pub url: String,
    /// Tokens whose `iat` is older than this are rejected.
    #[serde(default = "default_max_token_age_secs")]
    pub max_token_age_secs: u64,
}

fn default_max_token_age_secs() -> u64 {
    DEFAULT_MAX_TOKEN_AGE_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub artifact: Artifact,
    /// Optional `owner/repo` on GitHub for reporting deployment statuses.
    #[serde(default)]
    pub github_repo: Option<String>,
    pub environments: BTreeMap<Name, Environment>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// OCI repository, without tag or digest (e.g. `ghcr.io/owner/app`).
    pub image: String,
    pub version_pattern: VersionPattern,
    pub cosign: CosignIdentity,
}

/// Who must have signed the artifact (keyless cosign verification).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignIdentity {
    /// Exact certificate identity (`--certificate-identity`).
    pub identity: String,
    /// Exact certificate OIDC issuer (`--certificate-oidc-issuer`). `https://` only.
    pub issuer: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// A request is authorized if it matches at least one rule.
    pub allow: Vec<AllowRule>,
    /// Optional GitHub environment name override (defaults to this environment's name).
    #[serde(default)]
    pub github_environment: Option<String>,
    pub target: Target,
}

/// One authorization rule. Every field must match exactly; there are no wildcards.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Name of an entry in `issuers`.
    pub issuer: Name,
    /// Required `aud` claim.
    pub audience: String,
    /// Additional claims that must be present with exactly these string values.
    /// Must include `sub`: issuer and audience alone do not identify a caller,
    /// since any GitHub repository can request a token for any audience.
    pub claims: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// Run a fixed command on a remote host over SSH. The destination should pin the
    /// key to its deploy script with `command=` in `authorized_keys`.
    Ssh {
        host: String,
        user: String,
        #[serde(default)]
        port: Option<u16>,
        /// Fixed argv; the digest and version are appended as validated arguments.
        command: Vec<String>,
    },
    /// `docker compose pull` / `up -d` on this host, pinned to the digest.
    Compose {
        /// Absolute path of the compose project directory.
        project_dir: PathBuf,
    },
    /// Sync a verified artifact to an S3 bucket using the host's AWS credentials.
    S3 {
        bucket: String,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        cloudfront_distribution_id: Option<String>,
    },
    /// Escape hatch: run a fixed local program; the digest and version are
    /// appended as validated arguments.
    Script {
        /// Fixed argv; the first element must be an absolute path.
        command: Vec<String>,
    },
}
