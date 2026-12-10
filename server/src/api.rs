//! HTTP API.
//!
//! - `POST /v1/deploys` — request a deploy (`{project, environment, version}`).
//! - `GET  /v1/deploys/{id}` — status of one deploy.
//! - `GET  /v1/projects/{project}/environments/{environment}` — current deploy and history.
//! - `GET  /healthz` — liveness, unauthenticated.
//!
//! Every `/v1` route needs `Authorization: Bearer <OIDC token>`. Error bodies are
//! deliberately generic; the reason is logged and, for policy denials, audited.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use deployer_policy::{Action, Claims, authorize};
use deployer_store::{DeployRecord, NewDeploy};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::pipeline::{self, Accepted};
use crate::{App, Backends, db_time, now};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
const HISTORY_LIMIT: u32 = 20;

pub fn router<B: Backends>(app: Arc<App<B>>) -> Router {
    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics::<B>))
        .route("/v1/deploys", post(create_deploy::<B>))
        .route("/v1/deploys/{id}", get(get_deploy::<B>))
        .route(
            "/v1/projects/{project}/environments/{environment}",
            get(get_environment::<B>),
        );
    if app.admin.is_some() {
        r = r.merge(crate::admin::router::<B>());
    }
    r.layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route(
            "/v1/webhooks/custom/{project}/{environment}",
            post(custom_webhook_handler::<B>).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)),
        )
        .route(
            "/v1/webhooks/github",
            post(crate::github::webhook_handler::<B>)
                .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)),
        )
        .route(
            "/v1/webhooks/gitlab",
            post(crate::gitlab::webhook_handler::<B>)
                .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)),
        )
        .with_state(app)
}

#[derive(Debug)]
pub(crate) enum ApiError {
    Unauthorized,
    TokenReused,
    Forbidden,
    NotFound,
    TooManyRequests(u64),
    Internal,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message, retry_after) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", None),
            Self::TokenReused => (StatusCode::UNAUTHORIZED, "token already used", None),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden", None),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found", None),
            Self::TooManyRequests(secs) => (
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
                Some(secs),
            ),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error", None),
        };
        let mut response = (status, Json(json!({ "error": message }))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
        }
        if let Some(secs) = retry_after
            && let Ok(val) = header::HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, val);
        }
        response
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %e, "internal error");
    ApiError::Internal
}

/// Extracts and verifies the bearer token.
async fn authenticate<B: Backends>(app: &App<B>, headers: &HeaderMap) -> Result<Claims, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or(ApiError::Unauthorized)?;
    app.tokens.verify(token).await.map_err(|e| {
        tracing::info!(error = %e, "token rejected");
        ApiError::Unauthorized
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployRequest {
    project: String,
    environment: String,
    version: String,
    #[serde(default)]
    github_deployment_id: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DeployAccepted {
    id: i64,
    status: &'static str,
    url: String,
}

async fn create_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(request): Json<DeployRequest>,
) -> Result<(StatusCode, Json<DeployAccepted>), ApiError> {
    let claims = authenticate(&app, &headers).await?;
    let now = now();

    let config = app.config();
    let grant = match authorize(
        &config,
        &claims,
        &request.project,
        &request.environment,
        Action::Deploy {
            version: &request.version,
        },
        now,
    ) {
        Ok(grant) => grant,
        Err(denial) => {
            tracing::warn!(
                project = %request.project,
                environment = %request.environment,
                subject = claims.subject().unwrap_or("-"),
                reason = %denial,
                "deploy denied"
            );
            audit_denial(&app, &claims, &request, denial.to_string(), now).await;
            return Err(ApiError::Forbidden);
        }
    };

    let target_key = format!("deploy:{}/{}", grant.project, grant.environment);
    if let Err(retry) = app
        .rate_limiter
        .check(&target_key, app.rate_limits.deploy_per_target)
    {
        tracing::warn!(
            project = %grant.project,
            environment = %grant.environment,
            "deploy API rate limit exceeded"
        );
        return Err(ApiError::TooManyRequests(
            crate::ratelimit::retry_after_secs(retry),
        ));
    }

    // Each token deploys at most once.
    let Some(jti) = claims.jti.clone() else {
        tracing::info!("token without jti rejected");
        return Err(ApiError::Unauthorized);
    };
    let (iss, exp) = (claims.iss.clone(), db_time(claims.exp));
    let first_use = app
        .with_store(move |s| s.consume_token(&iss, &jti, exp, db_time(now)))
        .await
        .map_err(internal)?;
    if !first_use {
        tracing::warn!(
            subject = claims.subject().unwrap_or("-"),
            "token replay rejected"
        );
        return Err(ApiError::TokenReused);
    }

    let project = grant.project.to_string();
    let environment = grant.environment.to_string();
    let version = request.version;
    let audit_claims = serde_json::to_value(&claims.extra).map_err(internal)?;
    let id = {
        let (project, environment, version) =
            (project.clone(), environment.clone(), version.clone());
        let issuer = claims.iss.clone();
        let subject = claims.subject().map(str::to_owned);
        app.with_store(move |s| {
            s.create_deploy(&NewDeploy {
                project: &project,
                environment: &environment,
                version: &version,
                issuer: &issuer,
                subject: subject.as_deref(),
                claims: &audit_claims,
                requested_at: db_time(now),
            })
        })
        .await
        .map_err(internal)?
    };
    tracing::info!(
        deploy = id,
        %project,
        %environment,
        %version,
        subject = claims.subject().unwrap_or("-"),
        "deploy accepted"
    );

    let actor = claims
        .subject()
        .map(str::to_owned)
        .unwrap_or_else(|| claims.iss.clone());
    let oidc_ref = claims.extra.get("ref").and_then(serde_json::Value::as_str);
    let oidc_tag = oidc_ref
        .and_then(|r| r.strip_prefix("refs/tags/"))
        .and_then(|t| crate::TriggerContext::clean(Some(t)));
    let oidc_branch = oidc_ref
        .and_then(|r| r.strip_prefix("refs/heads/"))
        .and_then(|b| crate::TriggerContext::clean(Some(b)));
    let oidc_sha =
        crate::TriggerContext::clean(claims.extra.get("sha").and_then(serde_json::Value::as_str));
    let oidc_repo = crate::TriggerContext::clean(
        claims
            .extra
            .get("repository")
            .and_then(serde_json::Value::as_str),
    );
    let trigger = crate::TriggerContext {
        kind: "oidc".into(),
        tag: oidc_tag,
        branch: oidc_branch,
        sha: oidc_sha,
        repo: oidc_repo,
    };
    tokio::spawn(pipeline::run(
        Arc::clone(&app),
        Accepted {
            id,
            project,
            environment,
            version,
            actor,
            trigger,
            pinned_digest: None,
            github_deployment_id: request.github_deployment_id,
        },
    ));

    Ok((
        StatusCode::ACCEPTED,
        Json(DeployAccepted {
            id,
            status: "queued",
            url: format!("/v1/deploys/{id}"),
        }),
    ))
}

async fn audit_denial<B: Backends>(
    app: &App<B>,
    claims: &Claims,
    request: &DeployRequest,
    reason: String,
    now: u64,
) {
    let issuer = claims.iss.clone();
    let subject = claims.subject().map(str::to_owned);
    // Bounded: these come from the caller and are stored as-is.
    let clip = |s: &str| s.chars().take(128).collect::<String>();
    let (project, environment, version) = (
        clip(&request.project),
        clip(&request.environment),
        clip(&request.version),
    );
    let result = app
        .with_store(move |s| {
            s.record_denial(&deployer_store::Denial {
                at: db_time(now),
                issuer: &issuer,
                subject: subject.as_deref(),
                project: &project,
                environment: &environment,
                version: Some(&version),
                reason: &reason,
            })
        })
        .await;
    if let Err(e) = result {
        tracing::error!(error = %e, "cannot record denial");
    }
}

/// Checks read access; a denial is reported as "not found" so that callers cannot
/// probe which projects, environments or deploys exist.
fn authorize_read<B: Backends>(
    app: &App<B>,
    claims: &Claims,
    project: &str,
    environment: &str,
) -> Result<(), ApiError> {
    let config = app.config();
    authorize(&config, claims, project, environment, Action::Read, now())
        .map(|_| ())
        .map_err(|denial| {
            tracing::info!(%project, %environment, reason = %denial, "read denied");
            ApiError::NotFound
        })
}

async fn get_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<DeployRecord>, ApiError> {
    let claims = authenticate(&app, &headers).await?;
    let record = app
        .with_store(move |s| s.get(id))
        .await
        .map_err(internal)?
        .ok_or(ApiError::NotFound)?;
    authorize_read(&app, &claims, &record.project, &record.environment)?;
    Ok(Json(record))
}

#[derive(Debug, Serialize)]
struct EnvironmentStatus {
    project: String,
    environment: String,
    current: Option<DeployRecord>,
    history: Vec<DeployRecord>,
}

async fn get_environment<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path((project, environment)): Path<(String, String)>,
) -> Result<Json<EnvironmentStatus>, ApiError> {
    let claims = authenticate(&app, &headers).await?;
    authorize_read(&app, &claims, &project, &environment)?;
    let (p, e) = (project.clone(), environment.clone());
    let (current, history) = app
        .with_store(move |s| Ok((s.current(&p, &e)?, s.history(&p, &e, HISTORY_LIMIT)?)))
        .await
        .map_err(internal)?;
    Ok(Json(EnvironmentStatus {
        project,
        environment,
        current,
        history,
    }))
}

/// Exposes aggregate operational counters in Prometheus text format (`0.0.4`).
/// Contains no secrets, emails, claims, or project/environment names.
async fn metrics<B: Backends>(State(app): State<Arc<App<B>>>) -> Result<Response, ApiError> {
    use std::fmt::Write as _;

    let snap = app
        .with_store(deployer_store::Store::metrics_snapshot)
        .await
        .map_err(internal)?;
    let uptime = app.started_at.elapsed().as_secs();
    let setup_mode = u8::from(app.setup_token().is_some());

    let mut out = String::with_capacity(512);
    out.push_str("# HELP deployer_uptime_seconds Seconds since deployer started.\n");
    out.push_str("# TYPE deployer_uptime_seconds gauge\n");
    let _ = writeln!(out, "deployer_uptime_seconds {uptime}");

    out.push_str(
        "# HELP deployer_setup_mode 1 when first-boot setup mode is active, 0 otherwise.\n",
    );
    out.push_str("# TYPE deployer_setup_mode gauge\n");
    let _ = writeln!(out, "deployer_setup_mode {setup_mode}");

    out.push_str("# HELP deployer_deploys_total Total deploys recorded by status.\n");
    out.push_str("# TYPE deployer_deploys_total counter\n");
    for (status, count) in snap.deploys_by_status {
        let _ = writeln!(
            out,
            "deployer_deploys_total{{status=\"{}\"}} {count}",
            status.as_str()
        );
    }

    out.push_str("# HELP deployer_denials_total Total policy denials recorded.\n");
    out.push_str("# TYPE deployer_denials_total counter\n");
    let _ = writeln!(out, "deployer_denials_total {}", snap.denials_total);

    out.push_str("# HELP deployer_admin_users_total Configured admin panel users by role.\n");
    out.push_str("# TYPE deployer_admin_users_total gauge\n");
    for (role, count) in snap.users_by_role {
        let _ = writeln!(
            out,
            "deployer_admin_users_total{{role=\"{}\"}} {count}",
            role.as_str()
        );
    }

    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response())
}

#[derive(Deserialize)]
struct CustomWebhookBody {
    version: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

const CUSTOM_WEBHOOK_DELIVERY_TTL_SECS: u64 = 24 * 3600;

/// Handles `POST /v1/webhooks/custom/{project}/{environment}` with
/// constant-time HMAC-SHA256 verification (`X-Deployer-Signature-256`),
/// delivery replay protection (`X-Deployer-Delivery`), and `core/policy`
/// version validation.
async fn custom_webhook_handler<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Path((project_in, env_in)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use deployer_policy::authorize_custom_webhook;
    use deployer_store::Denial;
    use subtle::ConstantTimeEq as _;

    let bucket = format!("webhook:custom:{project_in}:{env_in}");
    if let Err(retry) = app
        .rate_limiter
        .check(&bucket, app.rate_limits.github_webhook)
    {
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many requests" })),
        )
            .into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(
            &crate::ratelimit::retry_after_secs(retry).to_string(),
        ) {
            res.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return res;
    }

    let Some(secret) = crate::admin::lookup_custom_webhook_secret(&app, &project_in, &env_in).await
    else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    };

    let provided_sig = headers
        .get("x-deployer-signature-256")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("sha256="));
    let expected_sig = crate::notify::hmac_sha256_hex(secret.as_bytes(), &body);
    let sig_ok =
        provided_sig.is_some_and(|sig| bool::from(sig.as_bytes().ct_eq(expected_sig.as_bytes())));
    if !sig_ok {
        tracing::warn!(project = %project_in, env = %env_in, "custom webhook rejected: invalid signature");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let Some(delivery) = headers
        .get("x-deployer-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 128 && !d.chars().any(char::is_control))
        .map(str::to_owned)
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing or invalid X-Deployer-Delivery header" })),
        )
            .into_response();
    };

    let now_secs = now();
    let delivery_store = delivery.clone();
    let first = match app
        .with_store(move |s| {
            s.consume_token(
                "custom-webhook",
                &delivery_store,
                db_time(now_secs.saturating_add(CUSTOM_WEBHOOK_DELIVERY_TTL_SECS)),
                db_time(now_secs),
            )
        })
        .await
    {
        Ok(ok) => ok,
        Err(e) => {
            tracing::error!(error = %e, "cannot record custom webhook delivery");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "internal error" })),
            )
                .into_response();
        }
    };
    if !first {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "duplicate delivery" })),
        )
            .into_response();
    }

    let payload: CustomWebhookBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid JSON payload" })),
            )
                .into_response();
        }
    };
    let version = payload.version.trim().to_owned();
    let actor = payload.actor.trim().to_owned();

    let config = app.config();
    let (project_name, env_name) =
        match authorize_custom_webhook(&config, &project_in, &env_in, &version) {
            Ok(pair) => pair,
            Err(denial) => {
                let reason = denial.to_string();
                let (p_c, e_c, v_c, a_c) = (
                    project_in.clone(),
                    env_in.clone(),
                    version.clone(),
                    actor.clone(),
                );
                let _ = app
                    .with_store(move |s| {
                        s.record_denial(&Denial {
                            at: db_time(now_secs),
                            issuer: "custom-webhook",
                            subject: (!a_c.is_empty()).then_some(a_c.as_str()),
                            project: &p_c,
                            environment: &e_c,
                            version: Some(&v_c),
                            reason: &reason,
                        })
                    })
                    .await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": denial.to_string() })),
                )
                    .into_response();
            }
        };

    let project = project_name.to_string();
    let environment = env_name.to_string();
    let trigger = crate::TriggerContext {
        kind: "custom_webhook".into(),
        tag: crate::TriggerContext::clean(payload.tag.as_deref()),
        branch: crate::TriggerContext::clean(payload.branch.as_deref()),
        sha: crate::TriggerContext::clean(payload.sha.as_deref()),
        repo: crate::TriggerContext::clean(payload.repo.as_deref()),
    };
    let audit_claims = json!({
        "webhook_delivery": delivery,
        "webhook_actor": actor,
        "trigger": trigger.to_json(),
    });
    let (p_s, e_s, v_s, a_s) = (
        project.clone(),
        environment.clone(),
        version.clone(),
        actor.clone(),
    );
    let id = match app
        .with_store(move |s| {
            s.create_deploy(&NewDeploy {
                project: &p_s,
                environment: &e_s,
                version: &v_s,
                issuer: "custom-webhook",
                subject: (!a_s.is_empty()).then_some(a_s.as_str()),
                claims: &audit_claims,
                requested_at: db_time(now_secs),
            })
        })
        .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "cannot create deploy from custom webhook");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "internal error" })),
            )
                .into_response();
        }
    };

    tokio::spawn(pipeline::run(
        Arc::clone(&app),
        Accepted {
            id,
            project,
            environment,
            version,
            actor,
            trigger,
            pinned_digest: None,
            github_deployment_id: None,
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
