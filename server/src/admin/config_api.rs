//! Owner-managed configuration & append-only audit log API (`/api/admin/...`).
//!
//! Covers:
//! - Append-only configuration audit log (`GET /api/admin/audit`)
//! - Dedicated ed25519 SSH keypairs (`GET/POST /api/admin/ssh-keys/...`)
//! - Reusable deploy targets (`GET/POST /api/admin/targets/...`)
//! - Integrations: GitHub App, notifications, private registries (`/api/admin/integrations/...`)
//! - Projects & OIDC trigger rules (`GET/POST /api/admin/projects/...`)
//!
//! Every configuration mutation records an immutable audit entry capturing
//! `actor_email` and the exact `actor_role` held at the time of the change,
//! with all secrets strictly redacted.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use deployer_policy::AdminAction;
use deployer_store::{
    AuditFilter, ManagedProjectRecord, ManagedTargetRecord, NewAuditEntry, SshKeyRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::process::Command;

use crate::{App, Backends};

use super::{
    SessionAuth, check_csrf_header, db_time, is_setup_mode, json_error, load_session_for, now,
    with_security_headers,
};

const AUDIT_LIST_LIMIT: u32 = 100;

pub(super) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    Router::new()
        .route("/api/admin/audit", get(audit_list::<B>))
        .route("/api/admin/ssh-keys", get(ssh_keys_list::<B>))
        .route("/api/admin/ssh-keys/generate", post(ssh_keys_generate::<B>))
        .route(
            "/api/admin/ssh-keys/{name}/delete",
            post(ssh_keys_delete::<B>),
        )
        .route(
            "/api/admin/targets",
            get(targets_list::<B>).post(targets_upsert::<B>),
        )
        .route(
            "/api/admin/targets/{name}/delete",
            post(targets_delete::<B>),
        )
        .route("/api/admin/integrations", get(integrations_get::<B>))
        .route(
            "/api/admin/integrations/github",
            post(integrations_github_post::<B>),
        )
        .route(
            "/api/admin/integrations/notifications",
            post(integrations_notifications_post::<B>),
        )
        .route(
            "/api/admin/integrations/registries",
            post(integrations_registries_post::<B>),
        )
        .route(
            "/api/admin/projects",
            get(projects_list::<B>).post(projects_upsert::<B>),
        )
        .route(
            "/api/admin/projects/{name}/delete",
            post(projects_delete::<B>),
        )
        .route(
            "/api/admin/webhooks",
            get(webhooks_list::<B>).post(webhooks_upsert::<B>),
        )
        .route(
            "/api/admin/webhooks/{project}/{environment}/delete",
            post(webhooks_delete::<B>),
        )
}

fn json_ok<T: Serialize>(body: T) -> Response {
    with_security_headers((StatusCode::OK, Json(body)).into_response())
}

/// Appends an immutable audit entry capturing actor email and exact role at
/// the time of the mutation. Errors are logged loudly; callers should only
/// pass redacted details (never passwords, private keys, or secrets).
pub(super) async fn record_audit_event<B: Backends>(
    app: &App<B>,
    actor_email: &str,
    actor_role: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: serde_json::Value,
) {
    let at = db_time(now());
    let actor_email = actor_email.to_owned();
    let actor_role = actor_role.to_owned();
    let action = action.to_owned();
    let resource_type = resource_type.to_owned();
    let resource_id = resource_id.to_owned();
    if let Err(e) = app
        .with_store(move |s| {
            s.record_audit(&NewAuditEntry {
                at,
                actor_email: &actor_email,
                actor_role: &actor_role,
                action: &action,
                resource_type: &resource_type,
                resource_id: &resource_id,
                details: &details,
            })
        })
        .await
    {
        tracing::error!(error = %e, "failed to record admin audit entry");
    }
}

fn is_valid_slug(name: &str) -> bool {
    if name.is_empty() || name.len() > 48 {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn ssh_keys_dir<B: Backends>(app: &App<B>) -> PathBuf {
    let db = app.config().server.database.clone();
    let parent = db.parent().filter(|p| !p.as_os_str().is_empty());
    if db.to_string_lossy() == ":memory:" || parent == Some(Path::new("/")) {
        std::env::temp_dir().join(format!("deployer-ssh-keys-{}", std::process::id()))
    } else {
        parent.unwrap_or_else(|| Path::new(".")).join("ssh-keys")
    }
}

fn find_ssh_keygen() -> Option<PathBuf> {
    [
        "/usr/bin/ssh-keygen",
        "/usr/local/bin/ssh-keygen",
        "/bin/ssh-keygen",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

// --- Audit log --------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    resource_type: Option<String>,
}

async fn audit_list<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    }

    let actor = query
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let action = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let resource_type = query
        .resource_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    match app
        .with_store(move |s| {
            s.list_audit_logs(
                &AuditFilter {
                    actor_email: actor.as_deref(),
                    action: action.as_deref(),
                    resource_type: resource_type.as_deref(),
                },
                AUDIT_LIST_LIMIT,
            )
        })
        .await
    {
        Ok(entries) => json_ok(json!({ "entries": entries })),
        Err(e) => {
            tracing::error!(error = %e, "cannot list audit logs");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

// --- SSH keypairs -----------------------------------------------------------

#[derive(Serialize)]
struct SshKeyDto {
    name: String,
    public_key: String,
    fingerprint: String,
    authorized_keys_example: String,
    created_at: i64,
    created_by: String,
}

impl From<SshKeyRecord> for SshKeyDto {
    fn from(k: SshKeyRecord) -> Self {
        let authorized_keys_example = format!(
            "command=\"/usr/local/bin/deploy-wrapper\",restrict {}",
            k.public_key.trim()
        );
        Self {
            name: k.name,
            public_key: k.public_key,
            fingerprint: k.fingerprint,
            authorized_keys_example,
            created_at: k.created_at,
            created_by: k.created_by,
        }
    }
}

#[derive(Deserialize)]
struct GenerateSshKeyBody {
    name: String,
}

async fn ssh_keys_list<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    }

    match app.with_store(|s| s.list_ssh_keys()).await {
        Ok(keys) => {
            let dtos: Vec<SshKeyDto> = keys.into_iter().map(SshKeyDto::from).collect();
            json_ok(json!({ "keys": dtos }))
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot list ssh keys");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn ssh_keys_generate<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GenerateSshKeyBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name = body.name.trim().to_ascii_lowercase();
    if !is_valid_slug(&name) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Key name must be 1–48 lowercase letters, digits, '-' or '_'.",
        );
    }

    let name_check = name.clone();
    match app.with_store(move |s| s.get_ssh_key(&name_check)).await {
        Ok(Some(_)) => {
            return json_error(
                StatusCode::CONFLICT,
                &format!("SSH key '{name}' already exists."),
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(error = %e, "cannot check existing ssh key");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    }

    let Some(keygen) = find_ssh_keygen() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh-keygen binary not found on host.",
        );
    };

    let dir = ssh_keys_dir(&app);
    if let Err(e) = fs::create_dir_all(&dir) {
        tracing::error!(error = %e, dir = %dir.display(), "cannot create ssh-keys dir");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let priv_path = dir.join(&name);
    let pub_path = dir.join(format!("{name}.pub"));
    let _ = fs::remove_file(&priv_path);
    let _ = fs::remove_file(&pub_path);

    let out = match Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-C"])
        .arg(format!("deployer:{name}"))
        .arg("-f")
        .arg(&priv_path)
        .output()
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = %e, "ssh-keygen failed to start");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to run ssh-keygen.",
            );
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        tracing::error!(stderr = %stderr, "ssh-keygen exited with error");
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to generate ed25519 SSH keypair.",
        );
    }
    let _ = fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600));

    let public_key = match fs::read_to_string(&pub_path) {
        Ok(s) => s.trim().to_owned(),
        Err(e) => {
            tracing::error!(error = %e, "cannot read generated public key");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let fp_out = Command::new(&keygen)
        .args(["-lf"])
        .arg(&pub_path)
        .output()
        .await;
    let fingerprint = fp_out
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .nth(1)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let record = SshKeyRecord {
        name: name.clone(),
        public_key,
        private_key_path: priv_path.to_string_lossy().into_owned(),
        fingerprint: fingerprint.clone(),
        created_at: db_time(now()),
        created_by: auth.session.email.clone(),
    };
    let record_store = record.clone();
    if let Err(e) = app
        .with_store(move |s| s.insert_ssh_key(&record_store))
        .await
    {
        let _ = fs::remove_file(&priv_path);
        let _ = fs::remove_file(&pub_path);
        tracing::error!(error = %e, "cannot store ssh key");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "ssh_key.generate",
        "ssh_key",
        &name,
        json!({ "algorithm": "ed25519", "fingerprint": fingerprint }),
    )
    .await;

    json_ok(json!({
        "ok": true,
        "message": format!("Generated ed25519 SSH keypair '{name}'."),
        "key": SshKeyDto::from(record),
    }))
}

async fn ssh_keys_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name_store = name.clone();
    let deleted = match app.with_store(move |s| s.delete_ssh_key(&name_store)).await {
        Ok(Some(k)) => k,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "SSH key not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete ssh key");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let priv_path = PathBuf::from(&deleted.private_key_path);
    let _ = fs::remove_file(&priv_path);
    let _ = fs::remove_file(format!("{}.pub", deleted.private_key_path));

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "ssh_key.delete",
        "ssh_key",
        &name,
        json!({ "fingerprint": deleted.fingerprint }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({
        "ok": true,
        "message": format!("Revoked SSH keypair '{name}'."),
    }))
}

// --- Managed Targets --------------------------------------------------------

const VALID_TARGET_KINDS: &[&str] = &[
    "ssh",
    "compose",
    "s3",
    "kubernetes",
    "helm",
    "webhook",
    "script",
];

#[derive(Deserialize)]
struct UpsertTargetBody {
    name: String,
    kind: String,
    config: serde_json::Value,
    #[serde(default)]
    ssh_key_name: Option<String>,
}

async fn targets_list<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    }

    match app.with_store(|s| s.list_managed_targets()).await {
        Ok(targets) => {
            let items: Vec<serde_json::Value> = targets
                .into_iter()
                .map(|t| {
                    let config: serde_json::Value =
                        serde_json::from_str(&t.config_json).unwrap_or_else(|_| json!({}));
                    json!({
                        "name": t.name,
                        "kind": t.kind,
                        "config": config,
                        "ssh_key_name": t.ssh_key_name,
                        "updated_at": t.updated_at,
                        "updated_by": t.updated_by,
                    })
                })
                .collect();
            json_ok(json!({ "targets": items }))
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot list managed targets");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn targets_upsert<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpsertTargetBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name = body.name.trim().to_ascii_lowercase();
    if !is_valid_slug(&name) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Target name must be 1–48 lowercase letters, digits, '-' or '_'.",
        );
    }
    let kind = body.kind.trim().to_ascii_lowercase();
    if !VALID_TARGET_KINDS.contains(&kind.as_str()) {
        return json_error(StatusCode::BAD_REQUEST, "Unsupported target kind.");
    }
    if !body.config.is_object() {
        return json_error(StatusCode::BAD_REQUEST, "Target config must be an object.");
    }

    let ssh_key_name = body
        .ssh_key_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref key_name) = ssh_key_name {
        if kind != "ssh" {
            return json_error(
                StatusCode::BAD_REQUEST,
                "ssh_key_name is only valid for ssh targets.",
            );
        }
        let lookup = key_name.clone();
        match app.with_store(move |s| s.get_ssh_key(&lookup)).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("SSH key '{key_name}' does not exist."),
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot validate ssh key");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
            }
        }
    }

    let config_json = body.config.to_string();
    let rec = ManagedTargetRecord {
        name: name.clone(),
        kind: kind.clone(),
        config_json,
        ssh_key_name: ssh_key_name.clone(),
        updated_at: db_time(now()),
        updated_by: auth.session.email.clone(),
    };
    if let Err(e) = app.with_store(move |s| s.upsert_managed_target(&rec)).await {
        tracing::error!(error = %e, "cannot save managed target");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "target.upsert",
        "target",
        &name,
        json!({ "kind": kind, "ssh_key_name": ssh_key_name }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({
        "ok": true,
        "message": format!("Saved {kind} target '{name}'."),
    }))
}

async fn targets_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name_store = name.clone();
    match app
        .with_store(move |s| s.delete_managed_target(&name_store))
        .await
    {
        Ok(true) => {
            record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "target.delete",
                "target",
                &name,
                json!({}),
            )
            .await;
            app.sync_managed_overlay().await;
            json_ok(json!({ "ok": true, "message": format!("Deleted target '{name}'.") }))
        }
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Target not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete target");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

// --- Integrations (GitHub App, Notifications, Private Registries) -----------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredGithubIntegration {
    app_id: u64,
    installation_id: u64,
    private_key_pem: Option<String>,
    webhook_secret: Option<String>,
    api_base: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredNotification {
    name: String,
    kind: String, // "slack" | "webhook"
    url: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRegistry {
    host: String,
    username: String,
    #[serde(default)]
    password: Option<String>,
}

async fn integrations_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    }

    let raw = app
        .with_store(|s| {
            Ok((
                s.get_admin_setting("github")?,
                s.get_admin_setting("notifications")?,
                s.get_admin_setting("registries")?,
            ))
        })
        .await;
    let (gh_raw, notif_raw, reg_raw) = match raw {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "cannot load integrations");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let github = gh_raw
        .and_then(|s| serde_json::from_str::<StoredGithubIntegration>(&s).ok())
        .map(|g| {
            json!({
                "app_id": g.app_id,
                "installation_id": g.installation_id,
                "api_base": g.api_base.unwrap_or_default(),
                "has_private_key": g.private_key_pem.as_deref().is_some_and(|v| !v.is_empty()),
                "has_webhook_secret": g.webhook_secret.as_deref().is_some_and(|v| !v.is_empty()),
            })
        });

    let notifications: Vec<serde_json::Value> = notif_raw
        .and_then(|s| serde_json::from_str::<Vec<StoredNotification>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|n| {
            json!({
                "name": n.name,
                "kind": n.kind,
                "url": n.url,
                "events": n.events,
                "has_secret": n.secret.as_deref().is_some_and(|v| !v.is_empty()),
            })
        })
        .collect();

    let registries: Vec<serde_json::Value> = reg_raw
        .and_then(|s| serde_json::from_str::<Vec<StoredRegistry>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            json!({
                "host": r.host,
                "username": r.username,
                "has_password": r.password.as_deref().is_some_and(|v| !v.is_empty()),
            })
        })
        .collect();

    json_ok(json!({
        "github": github,
        "notifications": notifications,
        "registries": registries,
    }))
}

#[derive(Deserialize)]
struct GithubIntegrationBody {
    app_id: u64,
    installation_id: u64,
    #[serde(default)]
    private_key_pem: String,
    #[serde(default)]
    webhook_secret: String,
    #[serde(default)]
    api_base: String,
}

async fn integrations_github_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GithubIntegrationBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    if body.app_id == 0 || body.installation_id == 0 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GitHub App ID and Installation ID must be positive integers.",
        );
    }

    let existing = app
        .with_store(|s| s.get_admin_setting("github"))
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<StoredGithubIntegration>(&s).ok());

    let private_key_updated = !body.private_key_pem.trim().is_empty();
    let webhook_secret_updated = !body.webhook_secret.trim().is_empty();
    let stored = StoredGithubIntegration {
        app_id: body.app_id,
        installation_id: body.installation_id,
        private_key_pem: if private_key_updated {
            Some(body.private_key_pem.trim().to_owned())
        } else {
            existing.as_ref().and_then(|e| e.private_key_pem.clone())
        },
        webhook_secret: if webhook_secret_updated {
            Some(body.webhook_secret.trim().to_owned())
        } else {
            existing.as_ref().and_then(|e| e.webhook_secret.clone())
        },
        api_base: {
            let trimmed = body.api_base.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        },
    };

    let serialized = match serde_json::to_string(&stored) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize github integration");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("github", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save github integration");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.github.update",
        "integration",
        "github",
        json!({
            "app_id": stored.app_id,
            "installation_id": stored.installation_id,
            "private_key_updated": private_key_updated,
            "webhook_secret_updated": webhook_secret_updated,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({ "ok": true, "message": "GitHub App integration saved." }))
}

#[derive(Deserialize)]
struct NotificationsBody {
    notifications: Vec<StoredNotification>,
}

async fn integrations_notifications_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<NotificationsBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    for n in &body.notifications {
        if n.name.trim().is_empty() || !matches!(n.kind.as_str(), "slack" | "webhook") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Each notification needs a name and kind ('slack' or 'webhook').",
            );
        }
        if !(n.url.starts_with("https://") || n.url.starts_with("http://")) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Notification URL must start with http:// or https://.",
            );
        }
    }

    let count = body.notifications.len();
    let names: Vec<String> = body.notifications.iter().map(|n| n.name.clone()).collect();
    let serialized = match serde_json::to_string(&body.notifications) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize notifications");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("notifications", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save notifications");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.notifications.update",
        "integration",
        "notifications",
        json!({ "count": count, "names": names }),
    )
    .await;

    json_ok(json!({ "ok": true, "message": "Notification channels saved." }))
}

#[derive(Deserialize)]
struct RegistriesBody {
    registries: Vec<StoredRegistry>,
}

async fn integrations_registries_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<RegistriesBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let existing: Vec<StoredRegistry> = app
        .with_store(|s| s.get_admin_setting("registries"))
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut merged = Vec::with_capacity(body.registries.len());
    for mut r in body.registries {
        r.host = r.host.trim().to_ascii_lowercase();
        r.username = r.username.trim().to_owned();
        if r.host.is_empty() || r.username.is_empty() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Each registry requires a host and username.",
            );
        }
        if r.password.as_deref().is_none_or(str::is_empty) {
            r.password = existing
                .iter()
                .find(|e| e.host == r.host)
                .and_then(|e| e.password.clone());
        }
        merged.push(r);
    }

    let hosts: Vec<String> = merged.iter().map(|r| r.host.clone()).collect();
    let serialized = match serde_json::to_string(&merged) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize registries");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("registries", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save registries");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.registries.update",
        "integration",
        "registries",
        json!({ "hosts": hosts }),
    )
    .await;

    json_ok(json!({ "ok": true, "message": "Private registry credentials saved." }))
}

// --- Managed Projects & Triggers --------------------------------------------

#[derive(Deserialize)]
struct UpsertProjectBody {
    name: String,
    config: serde_json::Value,
}

async fn projects_list<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    }

    let cfg = app.base_config();
    let yaml_projects: Vec<serde_json::Value> = cfg
        .projects
        .iter()
        .map(|(name, proj)| {
            let envs: Vec<String> = proj.environments.keys().map(ToString::to_string).collect();
            json!({
                "name": name.to_string(),
                "source": "yaml",
                "image": proj.artifact.image,
                "version_pattern": proj.artifact.version_pattern.as_str(),
                "environments": envs,
            })
        })
        .collect();

    let managed = match app.with_store(|s| s.list_managed_projects()).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list managed projects");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let ui_projects: Vec<serde_json::Value> = managed
        .into_iter()
        .map(|p| {
            let config: serde_json::Value =
                serde_json::from_str(&p.config_json).unwrap_or_else(|_| json!({}));
            json!({
                "name": p.name,
                "source": "ui",
                "config": config,
                "updated_at": p.updated_at,
                "updated_by": p.updated_by,
            })
        })
        .collect();

    json_ok(json!({
        "yaml_projects": yaml_projects,
        "managed_projects": ui_projects,
    }))
}

async fn projects_upsert<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpsertProjectBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name = body.name.trim().to_ascii_lowercase();
    if !is_valid_slug(&name) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Project name must be 1–48 lowercase letters, digits, '-' or '_'.",
        );
    }
    if !body.config.is_object() {
        return json_error(StatusCode::BAD_REQUEST, "Project config must be an object.");
    }

    let rec = ManagedProjectRecord {
        name: name.clone(),
        config_json: body.config.to_string(),
        updated_at: db_time(now()),
        updated_by: auth.session.email.clone(),
    };
    if let Err(e) = app
        .with_store(move |s| s.upsert_managed_project(&rec))
        .await
    {
        tracing::error!(error = %e, "cannot save managed project");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "project.upsert",
        "project",
        &name,
        json!({
            "image": body.config.get("image"),
            "environments": body.config.get("environments"),
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({
        "ok": true,
        "message": format!("Saved project '{name}'."),
    }))
}

async fn projects_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name_store = name.clone();
    match app
        .with_store(move |s| s.delete_managed_project(&name_store))
        .await
    {
        Ok(true) => {
            record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "project.delete",
                "project",
                &name,
                json!({}),
            )
            .await;
            app.sync_managed_overlay().await;
            json_ok(json!({ "ok": true, "message": format!("Deleted project '{name}'.") }))
        }
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Project not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete project");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

// --- Custom HMAC-SHA256 Webhook Triggers ------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredWebhookTrigger {
    project: String,
    environment: String,
    secret: String,
    updated_at: i64,
    updated_by: String,
}

/// Looks up the stored HMAC-SHA256 secret for a custom inbound webhook trigger
/// (`POST /v1/webhooks/custom/{project}/{environment}`).
pub(crate) async fn lookup_custom_webhook_secret<B: Backends>(
    app: &App<B>,
    project: &str,
    environment: &str,
) -> Option<String> {
    let raw = app
        .with_store(|s| s.get_admin_setting("webhook_triggers"))
        .await
        .ok()
        .flatten()?;
    let list: Vec<StoredWebhookTrigger> = serde_json::from_str(&raw).ok()?;
    list.into_iter()
        .find(|w| w.project == project && w.environment == environment)
        .map(|w| w.secret)
}

async fn webhooks_list<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(_) => {}
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    }

    let list: Vec<StoredWebhookTrigger> = app
        .with_store(|s| s.get_admin_setting("webhook_triggers"))
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let items: Vec<serde_json::Value> = list
        .into_iter()
        .map(|w| {
            json!({
                "project": w.project,
                "environment": w.environment,
                "endpoint": format!("/v1/webhooks/custom/{}/{}", w.project, w.environment),
                "has_secret": !w.secret.is_empty(),
                "updated_at": w.updated_at,
                "updated_by": w.updated_by,
            })
        })
        .collect();

    json_ok(json!({ "webhooks": items }))
}

#[derive(Deserialize)]
struct UpsertWebhookTriggerBody {
    project: String,
    environment: String,
    #[serde(default)]
    secret: String,
}

async fn webhooks_upsert<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpsertWebhookTriggerBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let project = body.project.trim().to_owned();
    let environment = body.environment.trim().to_owned();
    if project.is_empty() || environment.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Project and environment are required.",
        );
    }

    let generated = body.secret.trim().is_empty();
    let secret = if generated {
        super::random_hex(32)
    } else {
        body.secret.trim().to_owned()
    };
    if secret.len() < 16 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Webhook secret must be at least 16 characters.",
        );
    }

    let mut list: Vec<StoredWebhookTrigger> = app
        .with_store(|s| s.get_admin_setting("webhook_triggers"))
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let at = db_time(now());
    list.retain(|w| !(w.project == project && w.environment == environment));
    list.push(StoredWebhookTrigger {
        project: project.clone(),
        environment: environment.clone(),
        secret: secret.clone(),
        updated_at: at,
        updated_by: auth.session.email.clone(),
    });

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize webhook triggers");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("webhook_triggers", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save webhook triggers");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "webhook_trigger.upsert",
        "webhook_trigger",
        &format!("{project}/{environment}"),
        json!({ "generated_secret": generated }),
    )
    .await;

    json_ok(json!({
        "ok": true,
        "endpoint": format!("/v1/webhooks/custom/{project}/{environment}"),
        "secret": if generated { serde_json::Value::String(secret) } else { serde_json::Value::Null },
        "message": format!("Saved custom webhook trigger for {project}/{environment}."),
    }))
}

async fn webhooks_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath((project, environment)): AxumPath<(String, String)>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let mut list: Vec<StoredWebhookTrigger> = app
        .with_store(|s| s.get_admin_setting("webhook_triggers"))
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let before = list.len();
    list.retain(|w| !(w.project == project && w.environment == environment));
    if list.len() == before {
        return json_error(StatusCode::NOT_FOUND, "Webhook trigger not found.");
    }

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize webhook triggers");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("webhook_triggers", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save webhook triggers");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "webhook_trigger.delete",
        "webhook_trigger",
        &format!("{project}/{environment}"),
        json!({}),
    )
    .await;

    json_ok(json!({
        "ok": true,
        "message": format!("Removed custom webhook trigger for {project}/{environment}."),
    }))
}
