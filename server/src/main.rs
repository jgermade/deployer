//! deployer: OIDC-authenticated, cosign-verifying deploy server.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use deployer::{App, Backends, HttpNotifier, OptionalGitHubReporter, OptionalSmtpMailer, router};
use deployer_artifact::{CosignVerifier, OciResolver};
use deployer_config::{Config, Target};
use deployer_oidc::HttpFetcher;
use deployer_store::Store;
use deployer_targets::{AwsObjectStore, OciArtifactSource, Runner, Tools};

const USAGE: &str = "usage: deployer <check-config|serve> <config.yaml>";
const COSIGN_TIMEOUT: Duration = Duration::from_secs(120);

struct Production;

impl Backends for Production {
    type Fetcher = HttpFetcher;
    type Resolver = OciResolver;
    type Verifier = CosignVerifier;
    type Runner = Runner<OciArtifactSource, Option<AwsObjectStore>>;
    type Mailer = OptionalSmtpMailer;
    type Reporter = OptionalGitHubReporter;
    type Notifier = HttpNotifier;
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check-config", path] => check_config(Path::new(path)),
        ["serve", path] => serve(Path::new(path)),
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn check_config(path: &Path) -> ExitCode {
    match Config::load(path) {
        Ok(config) => {
            let environments: usize = config.projects.values().map(|p| p.environments.len()).sum();
            println!(
                "configuration OK: {} issuer(s), {} project(s), {} environment(s)",
                config.issuers.len(),
                config.projects.len(),
                environments
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn serve(path: &Path) -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(path)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(path: &Path) -> Result<(), String> {
    let config = Config::load(path).map_err(|e| e.to_string())?;
    let store = Store::open(&config.server.database)
        .map_err(|e| format!("{}: {e}", config.server.database.display()))?;
    let interrupted = store
        .fail_interrupted(i64::try_from(deployer::now()).unwrap_or(i64::MAX))
        .map_err(|e| e.to_string())?;
    if interrupted > 0 {
        tracing::warn!(
            count = interrupted,
            "marked deploys interrupted by restart as failed"
        );
    }

    let registry_creds = deployer_artifact::RegistryCredentials::from_config(&config.registries)?;
    if !registry_creds.is_empty() {
        tracing::info!(
            count = registry_creds.len(),
            "private OCI registry credentials loaded"
        );
    }
    let fetcher = HttpFetcher::new().map_err(|e| e.to_string())?;
    let verifier = CosignVerifier::with_credentials(
        config.server.cosign_binary.clone(),
        COSIGN_TIMEOUT,
        registry_creds.clone(),
    );
    let tools = Tools::discover();
    tracing::info!(
        docker = ?tools.docker,
        ssh = ?tools.ssh,
        kubectl = ?tools.kubectl,
        helm = ?tools.helm,
        "helper programs"
    );
    let has_s3 = config
        .projects
        .values()
        .flat_map(|p| p.environments.values())
        .any(|e| matches!(e.target, Target::S3 { .. }));
    let object_store = if has_s3 {
        Some(AwsObjectStore::from_env().await)
    } else {
        None
    };
    let runner = Runner::with_s3(
        tools,
        OciArtifactSource::with_credentials(registry_creds.clone()),
        object_store,
    );
    let mailer = OptionalSmtpMailer::from_config(config.admin.as_ref());
    let admin_public_url = config.admin.as_ref().map(|a| a.public_url.clone());
    if let Some(admin) = &config.admin {
        tracing::info!(public_url = %admin.public_url, "admin panel enabled");
    }
    let reporter = OptionalGitHubReporter::from_config(config.github.as_ref())?;
    if let Some(gh) = &config.github {
        tracing::info!(
            app_id = gh.app_id,
            installation_id = gh.installation_id,
            "GitHub Deployments reporting enabled"
        );
    }
    let notifier = HttpNotifier::from_config(&config.notifications)?;
    if !config.notifications.is_empty() {
        tracing::info!(
            count = config.notifications.len(),
            "outbound notifications enabled"
        );
    }
    let webhook_secret = match config
        .github
        .as_ref()
        .and_then(|g| g.webhook_secret_env.as_deref())
    {
        Some(var) => {
            let val = std::env::var(var).map_err(|_| {
                format!("GitHub webhook secret environment variable {var:?} is not set")
            })?;
            if val.is_empty() {
                return Err(format!(
                    "GitHub webhook secret environment variable {var:?} is empty"
                ));
            }
            tracing::info!("GitHub deployment webhook trigger enabled");
            Some(val.into_bytes())
        }
        None => None,
    };
    let listen = config.server.listen;
    let mut app = App::<Production>::new(
        config,
        fetcher,
        OciResolver::with_credentials(registry_creds),
        verifier,
        runner,
        mailer,
        reporter,
        notifier,
        store,
    )?;
    if let Some(secret) = webhook_secret {
        app = app.with_github_webhook_secret(secret);
    }
    app.load_config_source(path);
    app.load_ui_notifications().await;
    let setup_token = app.setup_token();
    let app = Arc::new(app);

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    tracing::info!(%listen, "deployer listening");
    if let (Some(token), Some(public_url)) = (setup_token, admin_public_url) {
        eprintln!(
            "\n============================================================\n\
             SETUP MODE — no owner account exists yet\n\
             Open:  {public_url}/setup\n\
             Token: {token}\n\
             ============================================================\n"
        );
    }

    let reload_app = Arc::clone(&app);
    let reload_path = path.to_path_buf();
    tokio::spawn(async move {
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(sig) => sig,
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGHUP");
                return;
            }
        };
        while hup.recv().await.is_some() {
            tracing::info!(path = %reload_path.display(), "SIGHUP received; reloading configuration");
            match Config::load(&reload_path) {
                Ok(next) => match reload_app.reload_config(next) {
                    Ok(()) => {
                        reload_app.load_config_source(&reload_path);
                        tracing::info!("configuration reloaded successfully");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "configuration reload rejected; keeping previous config")
                    }
                },
                Err(e) => {
                    tracing::error!(error = %e, "invalid configuration on SIGHUP; keeping previous config");
                }
            }
        }
    });

    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

/// Resolves on SIGINT or SIGTERM. Deploys still running are marked as interrupted
/// on the next start.
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
