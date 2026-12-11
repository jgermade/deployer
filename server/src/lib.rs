//! The deployer HTTP service: authenticates requests (OIDC), authorizes them
//! (`deployer-policy`), and runs accepted deploys in the background, one at a time
//! per project/environment.

mod admin;
mod api;
mod github;
mod gitlab;
mod mailer;
mod notify;
mod pipeline;
mod ratelimit;
mod runtime_overlay;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use deployer_artifact::{Resolver, SignatureVerifier};
use deployer_config::Config;
use deployer_oidc::{JwksFetcher, TokenVerifier};
use deployer_store::Store;

pub use api::router;
pub use deployer_targets::{FetchSource, Job, TargetRunner, TransformStep, TriggerContext};
pub use github::{
    DeploymentReporter, DeploymentState, DeploymentTarget, GitHubReporter, NoopReporter,
    OptionalGitHubReporter,
};
pub use mailer::{Mailer, NoopMailer, OptionalSmtpMailer, SmtpMailer, SmtpSettings};
pub use notify::{DeployEvent, HttpNotifier, NoopNotifier, Notifier, UiChannel, hmac_sha256_hex};
pub use ratelimit::{RateLimiter, RateLimits};

/// Serializes deploys to one project/environment.
type TargetLock = Arc<tokio::sync::Mutex<()>>;

/// The pluggable parts of the service, so tests can replace network and process I/O.
pub trait Backends: Send + Sync + 'static {
    type Fetcher: JwksFetcher + 'static;
    type Resolver: Resolver + 'static;
    type Verifier: SignatureVerifier + 'static;
    type Runner: TargetRunner + 'static;
    type Mailer: Mailer + 'static;
    type Reporter: DeploymentReporter + 'static;
    type Notifier: Notifier + 'static;
}

pub struct App<B: Backends> {
    base_config: RwLock<Arc<Config>>,
    config: RwLock<Arc<Config>>,
    pub tokens: TokenVerifier<B::Fetcher>,
    pub resolver: B::Resolver,
    pub signatures: B::Verifier,
    pub runner: B::Runner,
    pub mailer: B::Mailer,
    pub reporter: B::Reporter,
    pub notifier: B::Notifier,
    pub store: Arc<Store>,
    pub(crate) admin: Option<admin::AdminState>,
    pub(crate) github_webhook_secret: Option<Vec<u8>>,
    ui_github_webhook_secrets: RwLock<Vec<Vec<u8>>>,
    ui_gitlab_webhook_secrets: RwLock<Vec<Vec<u8>>>,
    managed_gitlab_triggers: RwLock<Vec<gitlab::GitLabTriggerRule>>,
    managed_transforms: RwLock<HashMap<String, Vec<TransformStep>>>,
    managed_ssh_identities: RwLock<HashMap<(String, String), std::path::PathBuf>>,
    managed_fetches: RwLock<HashMap<String, FetchSource>>,
    pub(crate) rate_limiter: RateLimiter,
    pub(crate) rate_limits: RateLimits,
    pub(crate) started_at: Instant,
    locks: std::sync::Mutex<HashMap<(String, String), TargetLock>>,
    config_source: RwLock<Option<ConfigSource>>,
}

/// Where the YAML configuration was loaded from, and each project's YAML text as
/// written there (shown read-only in the admin panel).
#[derive(Debug, Clone, Default)]
pub struct ConfigSource {
    pub path: std::path::PathBuf,
    pub projects_yaml: std::collections::BTreeMap<String, String>,
}

impl<B: Backends> App<B> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        fetcher: B::Fetcher,
        resolver: B::Resolver,
        signatures: B::Verifier,
        runner: B::Runner,
        mailer: B::Mailer,
        reporter: B::Reporter,
        notifier: B::Notifier,
        store: Store,
    ) -> Result<Self, String> {
        let admin = match config.admin.as_ref() {
            Some(admin_cfg) => {
                let has_owner = store.has_owner().map_err(|e| e.to_string())?;
                Some(admin::AdminState::new(admin_cfg, has_owner)?)
            }
            None => None,
        };
        let effective = runtime_overlay::build_effective_config(&config, &store);
        let tokens = TokenVerifier::new(&effective.config, fetcher);
        Ok(Self {
            base_config: RwLock::new(Arc::new(config)),
            config: RwLock::new(Arc::new(effective.config)),
            tokens,
            resolver,
            signatures,
            runner,
            mailer,
            reporter,
            notifier,
            store: Arc::new(store),
            admin,
            github_webhook_secret: None,
            ui_github_webhook_secrets: RwLock::new(effective.github_webhook_secrets),
            ui_gitlab_webhook_secrets: RwLock::new(effective.gitlab_webhook_secrets),
            managed_gitlab_triggers: RwLock::new(effective.gitlab_triggers),
            managed_transforms: RwLock::new(effective.transforms),
            managed_ssh_identities: RwLock::new(effective.ssh_identities),
            managed_fetches: RwLock::new(effective.fetches),
            rate_limiter: RateLimiter::new(),
            rate_limits: RateLimits::default(),
            started_at: Instant::now(),
            locks: std::sync::Mutex::new(HashMap::new()),
            config_source: RwLock::new(None),
        })
    }

    /// Returns a snapshot of the currently active configuration (YAML + UI overlay).
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Returns a snapshot of the base YAML configuration without the UI overlay.
    pub(crate) fn base_config(&self) -> Arc<Config> {
        Arc::clone(&self.base_config.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Returns the Stage 03 transform steps configured for `project`, if any.
    pub(crate) fn transforms_for(&self, project: &str) -> Vec<TransformStep> {
        self.managed_transforms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(project)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the dedicated SSH private key path for `(project, environment)`, if any.
    pub(crate) fn ssh_identity_for(
        &self,
        project: &str,
        environment: &str,
    ) -> Option<std::path::PathBuf> {
        self.managed_ssh_identities
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(project.to_owned(), environment.to_owned()))
            .cloned()
    }

    /// Returns the optional Stage 02 fetch source override for `project`.
    pub(crate) fn fetch_for(&self, project: &str) -> Option<FetchSource> {
        self.managed_fetches
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(project)
            .cloned()
    }

    /// Rebuilds the effective runtime config by overlaying SQLite UI-managed
    /// targets, deploys, and GitHub webhook secret on top of `base_config`.
    pub(crate) async fn sync_managed_overlay(&self) {
        let base = self.base_config();
        let store = Arc::clone(&self.store);
        let effective = tokio::task::spawn_blocking(move || {
            runtime_overlay::build_effective_config(&base, &store)
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()));
        self.tokens.reload(&effective.config);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(effective.config);
        *self
            .ui_github_webhook_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.github_webhook_secrets;
        *self
            .ui_gitlab_webhook_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.gitlab_webhook_secrets;
        *self
            .managed_gitlab_triggers
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.gitlab_triggers;
        *self
            .managed_transforms
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.transforms;
        *self
            .managed_ssh_identities
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.ssh_identities;
        *self
            .managed_fetches
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.fetches;
    }

    /// Returns all active GitHub webhook HMAC secrets (across all UI-connected
    /// GitHub Apps plus the static environment-variable secret, if configured).
    pub(crate) fn effective_github_webhook_secrets(&self) -> Vec<Vec<u8>> {
        let mut out = self
            .ui_github_webhook_secrets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(env_secret) = &self.github_webhook_secret {
            out.push(env_secret.clone());
        }
        out
    }

    /// Returns all active GitLab webhook secret tokens (`X-Gitlab-Token`).
    pub(crate) fn effective_gitlab_webhook_secrets(&self) -> Vec<Vec<u8>> {
        self.ui_gitlab_webhook_secrets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns all UI-managed GitLab trigger rules matching `project_path` (case-insensitive).
    pub(crate) fn gitlab_triggers_for(&self, project_path: &str) -> Vec<gitlab::GitLabTriggerRule> {
        self.managed_gitlab_triggers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| r.project_path.eq_ignore_ascii_case(project_path))
            .cloned()
            .collect()
    }

    /// Hot-reloads projects, environments, allow rules, and OIDC issuers from a
    /// validated [`Config`]. Rejects changes to restart-only settings (`listen`,
    /// `database`, `cosign_binary`, or `admin.public_url` / enabled state) so
    /// operators never silently assume a listener or DB path moved.
    pub fn reload_config(&self, next: Config) -> Result<(), String> {
        let mut base_guard = self.base_config.write().unwrap_or_else(|e| e.into_inner());
        let cur = &*base_guard;
        if next.server.listen != cur.server.listen {
            return Err("server.listen changed; restart required".into());
        }
        if next.server.database != cur.server.database {
            return Err("server.database changed; restart required".into());
        }
        if next.server.cosign_binary != cur.server.cosign_binary {
            return Err("server.cosign_binary changed; restart required".into());
        }
        if next.admin.as_ref().map(|a| a.public_url.as_str())
            != cur.admin.as_ref().map(|a| a.public_url.as_str())
        {
            return Err("admin enabled state or public_url changed; restart required".into());
        }
        let effective = runtime_overlay::build_effective_config(&next, &self.store);
        self.tokens.reload(&effective.config);
        *base_guard = Arc::new(next);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(effective.config);
        *self
            .ui_github_webhook_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.github_webhook_secrets;
        *self
            .ui_gitlab_webhook_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.gitlab_webhook_secrets;
        *self
            .managed_gitlab_triggers
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.gitlab_triggers;
        *self
            .managed_transforms
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.transforms;
        *self
            .managed_ssh_identities
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.ssh_identities;
        *self
            .managed_fetches
            .write()
            .unwrap_or_else(|e| e.into_inner()) = effective.fetches;
        Ok(())
    }

    /// Returns the one-time setup token when the admin panel is in first-boot setup mode.
    pub fn setup_token(&self) -> Option<String> {
        self.admin.as_ref().and_then(admin::AdminState::setup_token)
    }

    /// Enables `POST /v1/webhooks/github` using the given HMAC-SHA256 shared secret.
    pub fn with_github_webhook_secret(mut self, secret: Vec<u8>) -> Self {
        self.github_webhook_secret = Some(secret);
        self
    }

    /// Hands the notification channels saved in the admin panel to the notifier.
    /// Called at startup and after every save; a read error keeps the current set.
    pub async fn load_ui_notifications(&self) {
        match self
            .with_store(|s| s.get_admin_setting("notifications"))
            .await
        {
            Ok(raw) => {
                let channels = admin::ui_channels_from_setting(raw.as_deref());
                self.notifier.set_ui_channels(&channels);
            }
            Err(e) => tracing::error!(error = %e, "cannot load notification channels"),
        }
    }

    /// Records the configuration file and the YAML text of its projects. Call it after
    /// loading (and after every successful reload of) the file at `path`. A read error
    /// only clears the record: the panel then shows no YAML.
    pub fn load_config_source(&self, path: &std::path::Path) {
        let source = match std::fs::read_to_string(path) {
            Ok(text) => Some(ConfigSource {
                // Absolute, so the panel can say exactly which file to edit.
                path: std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
                projects_yaml: deployer_config::project_sources(&text),
            }),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot read configuration source");
                None
            }
        };
        *self
            .config_source
            .write()
            .unwrap_or_else(|e| e.into_inner()) = source;
    }

    /// The configuration file and its projects' YAML, if recorded.
    pub(crate) fn config_source(&self) -> Option<ConfigSource> {
        self.config_source
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Overrides the default in-memory rate limits (primarily for tests).
    pub fn with_rate_limits(mut self, limits: RateLimits) -> Self {
        self.rate_limits = limits;
        self
    }

    /// The lock that serializes deploys to one project/environment.
    fn target_lock(&self, project: &str, environment: &str) -> TargetLock {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry((project.to_owned(), environment.to_owned()))
            .or_default()
            .clone()
    }

    /// Runs a store operation on a blocking thread.
    async fn with_store<T, F>(&self, op: F) -> Result<T, deployer_store::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Store) -> Result<T, deployer_store::StoreError> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || op(&store))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Timestamps are stored as SQLite integers.
fn db_time(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}
