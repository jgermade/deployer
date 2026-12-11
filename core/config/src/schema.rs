//! Configuration schema v0. Every struct rejects unknown fields so that typos
//! (e.g. `alow:`) fail loudly instead of silently weakening a rule.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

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
    /// Optional outbound notification destinations (webhooks and messaging apps).
    #[serde(default)]
    pub notifications: Vec<Notification>,
    /// Optional credentials for private OCI registries, keyed by registry `host[:port]`.
    #[serde(default)]
    pub registries: BTreeMap<String, RegistryAuthConfig>,
    /// Trusted OIDC issuers, referenced by name from allow rules.
    pub issuers: BTreeMap<Name, Issuer>,
    pub projects: BTreeMap<Name, Project>,
}

/// Credentials for a private OCI registry. Secrets are always read from environment variables.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAuthConfig {
    /// Static registry username (mutually exclusive with `username_env`).
    #[serde(default)]
    pub username: Option<String>,
    /// Environment variable holding the registry username (mutually exclusive with `username`).
    #[serde(default)]
    pub username_env: Option<String>,
    /// Environment variable holding the registry password or access token.
    pub password_env: String,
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
    /// Microsoft Teams incoming webhook created with Workflows (Adaptive Card message).
    Teams {
        url: String,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
    /// Discord channel webhook (`{"content": "..."}`, mentions disabled).
    Discord {
        url: String,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
    /// Google Chat space incoming webhook (`{"text": "..."}`).
    GoogleChat {
        url: String,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
    /// Telegram Bot API `sendMessage`. The bot token is read from `bot_token_env`.
    Telegram {
        bot_token_env: String,
        /// Numeric chat ID (e.g. `-1001234567890`) or public channel `@username`.
        chat_id: String,
        /// Bot API base URL (defaults to `https://api.telegram.org`).
        #[serde(default = "default_telegram_api_base")]
        api_base: String,
        #[serde(default = "default_notification_events")]
        events: Vec<NotificationEvent>,
        #[serde(default)]
        projects: Vec<Name>,
    },
}

/// Default Telegram Bot API base URL.
pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";

fn default_telegram_api_base() -> String {
    DEFAULT_TELEGRAM_API_BASE.to_owned()
}

impl Notification {
    /// Events this destination is subscribed to.
    pub fn events(&self) -> &[NotificationEvent] {
        match self {
            Self::Webhook { events, .. }
            | Self::Slack { events, .. }
            | Self::Teams { events, .. }
            | Self::Discord { events, .. }
            | Self::GoogleChat { events, .. }
            | Self::Telegram { events, .. } => events,
        }
    }

    /// Projects this destination is limited to (empty means all projects).
    pub fn projects(&self) -> &[Name] {
        match self {
            Self::Webhook { projects, .. }
            | Self::Slack { projects, .. }
            | Self::Teams { projects, .. }
            | Self::Discord { projects, .. }
            | Self::GoogleChat { projects, .. }
            | Self::Telegram { projects, .. } => projects,
        }
    }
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
    /// Optional environment variable holding the GitHub webhook HMAC secret.
    /// When set, `POST /v1/webhooks/github` is enabled.
    #[serde(default)]
    pub webhook_secret_env: Option<String>,
}

fn default_github_api_base() -> String {
    DEFAULT_GITHUB_API_BASE.to_owned()
}

/// Role of a user in the admin panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    /// Read-only access to the dashboard and management of own passkeys.
    Member,
    /// Member permissions plus operational actions (cancel queued deploys, rollback).
    Admin,
    /// Full control: admin permissions plus user management and SMTP settings.
    Owner,
}

impl AdminRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "member" => Some(Self::Member),
            "admin" => Some(Self::Admin),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Public origin URL where the admin panel is served (e.g. `https://deploy.example.com`).
    /// Used as the WebAuthn RP origin and RP ID (host), and controls the cookie `Secure` flag.
    pub public_url: String,
    /// Optional legacy/bootstrap email list (matched case-insensitively).
    /// When omitted, users are managed in SQLite starting from interactive setup mode.
    #[serde(default)]
    pub emails: Vec<String>,
    /// Admin session lifetime in seconds. Defaults to 28800 (8 hours).
    #[serde(default = "default_admin_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// Optional default SMTP relay configuration. Can also be configured interactively
    /// during first-boot setup and stored in SQLite.
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Minimum admin-panel role allowed to dispatch this project manually, or
    /// `None` when manual dispatch is off. Not part of the YAML schema: YAML
    /// projects keep the historical "admin and above"; UI-managed projects take
    /// it from their manual trigger (none means no manual dispatch).
    #[serde(skip_deserializing, default = "default_manual_dispatch")]
    pub manual_dispatch: Option<AdminRole>,
}

fn default_manual_dispatch() -> Option<AdminRole> {
    Some(AdminRole::Admin)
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
    /// Optional rules allowing GitHub `deployment` webhooks to trigger deploys
    /// to this environment. Empty means webhook triggers are denied.
    #[serde(default)]
    pub allow_github_deployments: Vec<GitHubDeploymentRule>,
    pub target: Target,
}

/// One authorization rule for GitHub `deployment` webhook events.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubDeploymentRule {
    /// Allowed GitHub creator logins (case-insensitive). Empty allows any creator.
    #[serde(default)]
    pub creators: Vec<String>,
    /// Optional additional anchored regex that `deployment.ref` must match
    /// (in addition to `project.artifact.version_pattern`).
    #[serde(default)]
    pub ref_pattern: Option<VersionPattern>,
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

/// Pages are revalidated on every request unless configured otherwise.
pub fn default_no_cache() -> Vec<String> {
    vec!["*.html".to_owned(), "*.htm".to_owned()]
}

/// Canned ACLs the `s3` target may set on uploaded objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum S3Acl {
    Private,
    PublicRead,
    BucketOwnerFullControl,
}

impl S3Acl {
    /// The value S3 expects in `x-amz-acl`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::PublicRead => "public-read",
            Self::BucketOwnerFullControl => "bucket-owner-full-control",
        }
    }
}

/// A secret value. `Debug` never prints it, so it cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// A reference to a stored secret by name, with the value the server found
/// for it (`None` when the secret no longer exists: using it must fail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    pub name: String,
    pub value: Option<SecretValue>,
}

impl SecretRef {
    /// The value, or an error naming the missing secret.
    pub fn resolve(&self) -> Result<&str, String> {
        match &self.value {
            Some(v) if !v.expose().is_empty() => Ok(v.expose()),
            Some(_) => Err(format!("secret {:?} is empty", self.name)),
            None => Err(format!("secret {:?} does not exist", self.name)),
        }
    }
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
        /// `Cache-Control` for every object that `no_cache` does not match.
        /// Unset: no header, so browsers and CDNs apply their own heuristics.
        #[serde(default)]
        cache_control: Option<String>,
        /// Globs of files uploaded with `Cache-Control: no-cache` instead. A glob
        /// without `/` matches the file name at any depth; `*` stays within one
        /// path segment and `**` crosses them. Matching ignores ASCII case.
        #[serde(default = "default_no_cache")]
        no_cache: Vec<String>,
        /// Canned ACL sent with every object. Unset: none, which is what buckets
        /// with ACLs disabled ("bucket owner enforced") require.
        #[serde(default)]
        acl: Option<S3Acl>,
    },
    /// Escape hatch: run a fixed local program; the digest and version are
    /// appended as validated arguments.
    Script {
        /// Fixed argv; the first element must be an absolute path.
        command: Vec<String>,
    },
    /// Trigger an external deploy endpoint via HTTP POST with the verified digest.
    Webhook {
        /// Destination URL (`https://`, or `http://localhost` / `http://127.0.0.1` for local dev).
        url: String,
        /// Optional environment variable holding an HMAC-SHA256 signing secret
        /// (sent in `X-Deployer-Signature: sha256=<hex>`).
        #[serde(default)]
        secret_env: Option<String>,
        /// Signing secret stored in the admin UI (Keys → Secrets), resolved by
        /// the server for UI-managed targets. Never read from YAML; when set it
        /// takes the place of `secret_env`.
        #[serde(skip)]
        signing_secret: Option<SecretRef>,
        /// Optional request timeout in seconds (defaults to 60, max 3600).
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Update a Kubernetes workload container image by digest and wait for rollout.
    Kubernetes {
        /// Target Kubernetes namespace (RFC 1123 DNS label).
        namespace: String,
        /// Workload reference: `deployment/<name>`, `statefulset/<name>`, or `daemonset/<name>`.
        workload: String,
        /// Container name inside the workload pod template.
        container: String,
        /// Optional absolute path to a kubeconfig file.
        #[serde(default)]
        kubeconfig: Option<PathBuf>,
        /// Optional kubeconfig context name.
        #[serde(default)]
        context: Option<String>,
        /// Optional rollout timeout in seconds (defaults to 300, max 3600).
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Upgrade or install a Helm release pinned to the verified digest.
    Helm {
        /// Helm release name (RFC 1123 DNS label, max 53 chars).
        release: String,
        /// Target Kubernetes namespace (RFC 1123 DNS label).
        namespace: String,
        /// Local absolute chart path or `oci://...` chart reference.
        chart: String,
        /// Optional absolute paths to Helm values YAML files (`-f`).
        #[serde(default)]
        values_files: Vec<PathBuf>,
        /// Helm value key set to `<image@digest>` via `--set-string`.
        #[serde(default)]
        set_image: Option<String>,
        /// Helm value key set to `<digest>` via `--set-string`.
        #[serde(default)]
        set_digest: Option<String>,
        /// Optional Helm value key set to `<version>` via `--set-string`.
        #[serde(default)]
        set_version: Option<String>,
        /// Optional absolute path to a kubeconfig file.
        #[serde(default)]
        kubeconfig: Option<PathBuf>,
        /// Optional kubeconfig context name.
        #[serde(default)]
        context: Option<String>,
        /// Optional Helm upgrade timeout in seconds (defaults to 300, max 3600).
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
}
