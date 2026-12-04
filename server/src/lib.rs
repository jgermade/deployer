//! The deployer HTTP service: authenticates requests (OIDC), authorizes them
//! (`deployer-policy`), and runs accepted deploys in the background, one at a time
//! per project/environment.

mod api;
mod pipeline;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use deployer_artifact::{Resolver, SignatureVerifier};
use deployer_config::Config;
use deployer_oidc::{JwksFetcher, TokenVerifier};
use deployer_store::Store;

pub use api::router;
pub use deployer_targets::{Job, TargetRunner};

/// Serializes deploys to one project/environment.
type TargetLock = Arc<tokio::sync::Mutex<()>>;

/// The pluggable parts of the service, so tests can replace network and process I/O.
pub trait Backends: Send + Sync + 'static {
    type Fetcher: JwksFetcher + 'static;
    type Resolver: Resolver + 'static;
    type Verifier: SignatureVerifier + 'static;
    type Runner: TargetRunner + 'static;
}

pub struct App<B: Backends> {
    pub config: Arc<Config>,
    pub tokens: TokenVerifier<B::Fetcher>,
    pub resolver: B::Resolver,
    pub signatures: B::Verifier,
    pub runner: B::Runner,
    pub store: Arc<Store>,
    locks: std::sync::Mutex<HashMap<(String, String), TargetLock>>,
}

impl<B: Backends> App<B> {
    pub fn new(
        config: Config,
        fetcher: B::Fetcher,
        resolver: B::Resolver,
        signatures: B::Verifier,
        runner: B::Runner,
        store: Store,
    ) -> Self {
        let tokens = TokenVerifier::new(&config, fetcher);
        Self {
            config: Arc::new(config),
            tokens,
            resolver,
            signatures,
            runner,
            store: Arc::new(store),
            locks: std::sync::Mutex::new(HashMap::new()),
        }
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
