//! The background part of a deploy: resolve, verify, run, record.

use std::sync::Arc;

use deployer_artifact::{Digest, Resolver, SignatureVerifier};
use deployer_config::NotificationEvent;
use deployer_store::Status;

use crate::github::{DeploymentReporter, DeploymentState, DeploymentTarget};
use crate::notify::{DeployEvent, Notifier};
use crate::{App, Backends, Job, TargetRunner, TriggerContext, db_time, now};

/// A deploy accepted by the API or admin rollback, waiting to run.
pub(crate) struct Accepted {
    pub id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    pub actor: String,
    /// Structured trigger metadata (tag, branch, sha, repo, kind) for downstream stages.
    pub trigger: TriggerContext,
    /// When set (admin rollback), skips tag resolution and verifies/deploys this exact digest.
    pub pinned_digest: Option<Digest>,
    /// Optional existing GitHub Deployment ID supplied by the caller.
    pub github_deployment_id: Option<u64>,
}

/// Runs one accepted deploy to completion and records the outcome.
pub(crate) async fn run<B: Backends>(app: Arc<App<B>>, deploy: Accepted) {
    let id = deploy.id;
    let gh_context = resolve_github_context(&app, &deploy);
    let gh_deployment_id = match (&gh_context, deploy.github_deployment_id) {
        (Some((repo, gh_env)), None) => {
            let target = DeploymentTarget {
                repo,
                environment: gh_env,
                git_ref: &deploy.version,
                deploy_id: id,
            };
            let desc = format!("Deploy #{id} ({})", deploy.version);
            match app.reporter.create_deployment(&target, &desc).await {
                Ok(created_id) => created_id,
                Err(e) => {
                    tracing::warn!(deploy = id, repo = %repo, error = %e, "GitHub create deployment failed");
                    None
                }
            }
        }
        (Some(_), Some(existing)) => Some(existing),
        (None, _) => None,
    };

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        report_best_effort(
            &app,
            id,
            repo,
            gh_id,
            DeploymentState::Queued,
            &format!("Deploy #{id} queued"),
        )
        .await;
    }

    let lock = app.target_lock(&deploy.project, &deploy.environment);
    let _guard = lock.lock().await;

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
            if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
                report_best_effort(
                    &app,
                    id,
                    repo,
                    gh_id,
                    DeploymentState::Inactive,
                    &format!("Deploy #{id} canceled"),
                )
                .await;
            }
            app.notifier
                .notify(&DeployEvent {
                    deploy_id: id,
                    project: &deploy.project,
                    environment: &deploy.environment,
                    version: &deploy.version,
                    digest: deploy.pinned_digest.as_ref().map(Digest::as_str),
                    event: NotificationEvent::Canceled,
                    actor: &deploy.actor,
                    error: Some("canceled before starting"),
                })
                .await;
            return;
        }
        Err(e) => {
            tracing::error!(deploy = id, error = %e, "cannot claim queued deploy");
            return;
        }
    }

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        report_best_effort(
            &app,
            id,
            repo,
            gh_id,
            DeploymentState::InProgress,
            &format!("Deploy #{id} in progress"),
        )
        .await;
    }

    let result = execute(&app, &deploy).await;
    let error = result.err();
    match &error {
        None => tracing::info!(deploy = id, "deploy succeeded"),
        Some(e) => tracing::warn!(deploy = id, error = %e, "deploy failed"),
    }
    let finished_at = db_time(now());
    let store_error = error.clone();
    if let Err(e) = app
        .with_store(move |s| s.finish(id, store_error.as_deref(), finished_at))
        .await
    {
        tracing::error!(deploy = id, error = %e, "cannot record deploy result");
    }

    if let (Some((repo, _)), Some(gh_id)) = (&gh_context, gh_deployment_id) {
        let (state, desc) = match &error {
            None => (
                DeploymentState::Success,
                format!("Deploy #{id} ({}) succeeded", deploy.version),
            ),
            Some(e) => (
                DeploymentState::Failure,
                format!("Deploy #{id} failed: {e}"),
            ),
        };
        report_best_effort(&app, id, repo, gh_id, state, &desc).await;
    }

    let stored_digest = app
        .with_store(move |s| s.get(id))
        .await
        .ok()
        .flatten()
        .and_then(|r| r.digest);
    let event = if error.is_some() {
        NotificationEvent::Failed
    } else {
        NotificationEvent::Succeeded
    };
    app.notifier
        .notify(&DeployEvent {
            deploy_id: id,
            project: &deploy.project,
            environment: &deploy.environment,
            version: &deploy.version,
            digest: stored_digest.as_deref(),
            event,
            actor: &deploy.actor,
            error: error.as_deref(),
        })
        .await;
}

fn resolve_github_context<B: Backends>(
    app: &App<B>,
    deploy: &Accepted,
) -> Option<(String, String)> {
    let config = app.config();
    let project = config.projects.get(deploy.project.as_str())?;
    let repo = project.github_repo.as_ref()?;
    let env = project.environments.get(deploy.environment.as_str())?;
    let gh_env = env
        .github_environment
        .clone()
        .unwrap_or_else(|| deploy.environment.clone());
    Some((repo.clone(), gh_env))
}

async fn report_best_effort<B: Backends>(
    app: &App<B>,
    deploy_id: i64,
    repo: &str,
    gh_id: u64,
    state: DeploymentState,
    description: &str,
) {
    if let Err(e) = app
        .reporter
        .report_status(repo, gh_id, state, description)
        .await
    {
        tracing::warn!(
            deploy = deploy_id,
            github_deployment = gh_id,
            state = state.as_str(),
            error = %e,
            "GitHub deployment status report failed"
        );
    }
}

async fn execute<B: Backends>(app: &App<B>, deploy: &Accepted) -> Result<(), String> {
    let id = deploy.id;
    let config = app.config();
    let project = config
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
        trigger: deploy.trigger.clone(),
        transforms: app.transforms_for(&deploy.project),
        ssh_identity_file: app.ssh_identity_for(&deploy.project, &deploy.environment),
        fetch: app.fetch_for(&deploy.project),
    };
    app.runner.run(&environment.target, &job).await
}

async fn set_status<B: Backends>(app: &App<B>, id: i64, status: Status) -> Result<(), String> {
    app.with_store(move |s| s.set_status(id, status))
        .await
        .map_err(|e| e.to_string())
}
