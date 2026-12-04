//! The background part of a deploy: resolve, verify, run, record.

use std::sync::Arc;

use deployer_artifact::{Digest, Resolver, SignatureVerifier};
use deployer_store::Status;

use crate::{App, Backends, Job, TargetRunner, db_time, now};

/// A deploy accepted by the API or admin rollback, waiting to run.
pub(crate) struct Accepted {
    pub id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    /// When set (admin rollback), skips tag resolution and verifies/deploys this exact digest.
    pub pinned_digest: Option<Digest>,
}

/// Runs one accepted deploy to completion and records the outcome.
pub(crate) async fn run<B: Backends>(app: Arc<App<B>>, deploy: Accepted) {
    let lock = app.target_lock(&deploy.project, &deploy.environment);
    let _guard = lock.lock().await;

    let id = deploy.id;
    let first_status = if deploy.pinned_digest.is_some() {
        Status::Verifying
    } else {
        Status::Resolving
    };
    match app
        .with_store(move |s| s.claim_queued(id, first_status))
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(deploy = id, "queued deploy was canceled before starting");
            return;
        }
        Err(e) => {
            tracing::error!(deploy = id, error = %e, "cannot claim queued deploy");
            return;
        }
    }

    let result = execute(&app, &deploy).await;
    let error = result.err();
    match &error {
        None => tracing::info!(deploy = id, "deploy succeeded"),
        Some(e) => tracing::warn!(deploy = id, error = %e, "deploy failed"),
    }
    let finished_at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.finish(id, error.as_deref(), finished_at))
        .await
    {
        tracing::error!(deploy = id, error = %e, "cannot record deploy result");
    }
}

async fn execute<B: Backends>(app: &App<B>, deploy: &Accepted) -> Result<(), String> {
    let id = deploy.id;
    // Policy has already checked that both exist; the config is immutable.
    let project = app
        .config
        .projects
        .get(deploy.project.as_str())
        .ok_or("project disappeared from configuration")?;
    let environment = project
        .environments
        .get(deploy.environment.as_str())
        .ok_or("environment disappeared from configuration")?;
    let image = &project.artifact.image;

    let digest = match &deploy.pinned_digest {
        Some(pinned) => {
            // Already claimed into `Status::Verifying`; digest is fixed and never re-resolved.
            pinned.clone()
        }
        None => {
            // Already claimed into `Status::Resolving`.
            let digest = app
                .resolver
                .resolve(image, &deploy.version)
                .await
                .map_err(|e| e.to_string())?;
            let digest_str = digest.to_string();
            app.with_store(move |s| s.set_digest(id, &digest_str))
                .await
                .map_err(|e| e.to_string())?;
            tracing::info!(deploy = id, %image, version = %deploy.version, %digest, "tag resolved");
            set_status(app, id, Status::Verifying).await?;
            digest
        }
    };

    app.signatures
        .verify(image, &digest, &project.artifact.cosign)
        .await
        .map_err(|e| e.to_string())?;

    set_status(app, id, Status::Deploying).await?;
    let job = Job {
        deploy_id: id,
        project: deploy.project.clone(),
        environment: deploy.environment.clone(),
        version: deploy.version.clone(),
        image: image.clone(),
        digest: digest.to_string(),
    };
    app.runner.run(&environment.target, &job).await
}

async fn set_status<B: Backends>(app: &App<B>, id: i64, status: Status) -> Result<(), String> {
    app.with_store(move |s| s.set_status(id, status))
        .await
        .map_err(|e| e.to_string())
}
