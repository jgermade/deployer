//! The deployer HTTP service: authenticates requests (OIDC), authorizes them
//! (`deployer-policy`), and runs accepted deploys in the background, one at a time
//! per project/environment.

mod admin;
mod api;
mod github;
mod mailer;
mod notify;
mod pipeline;
mod ratelimit;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use deployer_artifact::{Resolver, SignatureVerifier};
use deployer_config::Config;
use deployer_oidc::{JwksFetcher, TokenVerifier};
use deployer_store::Store;

pub use api::router;
pub use deployer_targets::{Job, TargetRunner};
pub use github::{
    DeploymentReporter, DeploymentState, DeploymentTarget, GitHubReporter, NoopReporter,
    OptionalGitHubReporter,
};
pub use mailer::{Mailer, NoopMailer, OptionalSmtpMailer, SmtpMailer, SmtpSettings};
pub use notify::{DeployEvent, HttpNotifier, NoopNotifier, Notifier, hmac_sha256_hex};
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
    pub config: Arc<Config>,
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
    pub(crate) rate_limiter: RateLimiter,
    pub(crate) rate_limits: RateLimits,
    pub(crate) started_at: Instant,
    locks: std::sync::Mutex<HashMap<(String, String), TargetLock>>,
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
        let tokens = TokenVerifier::new(&config, fetcher);
        Ok(Self {
            config: Arc::new(config),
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
            rate_limiter: RateLimiter::new(),
            rate_limits: RateLimits::default(),
            started_at: Instant::now(),
            locks: std::sync::Mutex::new(HashMap::new()),
        })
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
