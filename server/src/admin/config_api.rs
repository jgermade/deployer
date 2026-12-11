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

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use deployer_config::{Name, VersionPattern};
use deployer_policy::AdminAction;
use deployer_store::{
    AuditFilter, ManagedProjectRecord, ManagedTargetRecord, NewAuditEntry, SshKeyRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::process::Command;

use crate::github::{
    exchange_app_manifest, installation_account, is_valid_github_segment, list_installation_repos,
    list_repo_branches,
};
use crate::gitlab::{
    GitLabAuth, exchange_oauth_code, fetch_gitlab_username, is_valid_gitlab_project_path,
    list_gitlab_branches, list_gitlab_projects, register_gitlab_webhook,
};
use crate::{App, Backends};

use super::{
    SessionAuth, check_csrf_header, db_time, is_setup_mode, json_error, load_session_for, now,
    random_hex, with_security_headers,
};

const AUDIT_LIST_LIMIT: u32 = 100;
const GITHUB_MANIFEST_STATE_TTL_SECS: i64 = 900;

pub(super) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    Router::new()
        .route("/api/admin/audit", get(audit_list::<B>))
        .route("/api/admin/patterns/check", post(patterns_check::<B>))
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
        .route(
            "/api/admin/secrets",
            get(secrets_list::<B>).post(secrets_upsert::<B>),
        )
        .route(
            "/api/admin/secrets/{name}/delete",
            post(secrets_delete::<B>),
        )
        .route("/api/admin/integrations", get(integrations_get::<B>))
        .route(
            "/api/admin/integrations/github",
            post(integrations_github_post::<B>),
        )
        .route(
            "/api/admin/integrations/github/manifest",
            post(integrations_github_manifest_post::<B>),
        )
        .route(
            "/api/admin/integrations/github/disconnect",
            post(integrations_github_disconnect_post::<B>),
        )
        .route(
            "/api/admin/integrations/github/repos",
            get(integrations_github_repos_get::<B>),
        )
        .route(
            "/api/admin/integrations/github/repos/{owner}/{repo}/branches",
            get(integrations_github_branches_get::<B>),
        )
        .route("/admin/github/callback", get(github_manifest_callback::<B>))
        .route(
            "/admin/github/install-callback",
            get(github_install_callback::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab",
            post(integrations_gitlab_post::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab/oauth/start",
            post(integrations_gitlab_oauth_start_post::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab/oauth/delete",
            post(integrations_gitlab_oauth_delete_post::<B>),
        )
        .route("/admin/gitlab/callback", get(gitlab_oauth_callback::<B>))
        .route(
            "/api/admin/integrations/gitlab/{id}/delete",
            post(integrations_gitlab_delete_post::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab/projects",
            get(integrations_gitlab_projects_get::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab/branches",
            get(integrations_gitlab_branches_get::<B>),
        )
        .route(
            "/api/admin/integrations/gitlab/register-webhook",
            post(integrations_gitlab_register_webhook_post::<B>),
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
    let secret_ref = body.config.get("secret_ref").and_then(|v| v.as_str());
    if secret_ref.is_some() && kind != "webhook" {
        return json_error(
            StatusCode::BAD_REQUEST,
            "secret_ref is only valid for webhook targets.",
        );
    }
    if let Err(resp) = require_secrets(&app, secret_ref.into_iter().map(str::to_owned)).await {
        return resp;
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
    #[serde(default)]
    app_slug: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    owner_login: Option<String>,
    /// Account (user or organization) the App is installed on, as GitHub
    /// reported it. Differs from `owner_login` for a public App installed on an
    /// organization the owner chose on GitHub's install page.
    #[serde(default)]
    account_login: Option<String>,
}

impl StoredGithubIntegration {
    fn install_url(&self) -> Option<String> {
        let slug = self.app_slug.as_deref().filter(|s| !s.is_empty())?;
        Some(format!("https://github.com/apps/{slug}/installations/new"))
    }

    /// Account the installation's repositories belong to, best known first.
    fn repo_account(&self) -> Option<&str> {
        self.account_login
            .as_deref()
            .or(self.owner_login.as_deref())
            .filter(|s| !s.is_empty())
    }

    fn effective_api_base(&self) -> &str {
        self.api_base
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.github.com")
    }

    fn is_connected(&self) -> bool {
        self.app_id > 0
            && self.installation_id > 0
            && self
                .private_key_pem
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
    }
}

fn parse_github_integrations(raw: Option<String>) -> Vec<StoredGithubIntegration> {
    let Some(s) = raw else {
        return Vec::new();
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(list) = serde_json::from_str::<Vec<StoredGithubIntegration>>(trimmed) {
        return list;
    }
    if let Ok(single) = serde_json::from_str::<StoredGithubIntegration>(trimmed) {
        return vec![single];
    }
    Vec::new()
}

fn github_integration_json(g: &StoredGithubIntegration) -> serde_json::Value {
    json!({
        "app_id": g.app_id,
        "installation_id": g.installation_id,
        "api_base": g.api_base.as_deref().unwrap_or(""),
        "app_slug": g.app_slug.as_deref().unwrap_or(""),
        "app_name": g.app_name.as_deref().unwrap_or(""),
        "html_url": g.html_url.as_deref().unwrap_or(""),
        "owner_login": g.owner_login.as_deref().unwrap_or(""),
        "account_login": g.account_login.as_deref().unwrap_or(""),
        "install_url": g.install_url().unwrap_or_default(),
        "connected": g.is_connected(),
        "has_private_key": g.private_key_pem.as_deref().is_some_and(|v| !v.is_empty()),
        "has_webhook_secret": g.webhook_secret.as_deref().is_some_and(|v| !v.is_empty()),
    })
}

fn upsert_github_integration(
    list: &mut Vec<StoredGithubIntegration>,
    entry: StoredGithubIntegration,
) {
    if let Some(pos) = list.iter().position(|g| g.app_id == entry.app_id) {
        list[pos] = entry;
    } else {
        list.push(entry);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingGithubManifestState {
    state: String,
    created_at: i64,
    api_base: String,
}

/// Notification kinds the admin UI can store.
const NOTIFICATION_KINDS: &[&str] = &[
    "webhook",
    "slack",
    "teams",
    "discord",
    "google_chat",
    "telegram",
];

/// Admin-panel channels as the notifier takes them. Empty `events` means the
/// default (succeeded and failed); unknown event names are ignored.
pub(crate) fn ui_channels_from_setting(raw: Option<&str>) -> Vec<crate::UiChannel> {
    use deployer_config::NotificationEvent;
    let stored: Vec<StoredNotification> = raw
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    stored
        .into_iter()
        .map(|n| {
            let mut events: Vec<NotificationEvent> = n
                .events
                .iter()
                .filter_map(|e| match e.as_str() {
                    "succeeded" => Some(NotificationEvent::Succeeded),
                    "failed" => Some(NotificationEvent::Failed),
                    "canceled" => Some(NotificationEvent::Canceled),
                    _ => None,
                })
                .collect();
            if events.is_empty() {
                events = vec![NotificationEvent::Succeeded, NotificationEvent::Failed];
            }
            crate::UiChannel {
                name: n.name,
                kind: n.kind,
                url: n.url,
                secret: n.secret,
                chat_id: n.chat_id,
                events,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredNotification {
    name: String,
    /// One of [`NOTIFICATION_KINDS`].
    kind: String,
    /// Webhook URL. Empty for Telegram, which posts to the Bot API.
    #[serde(default)]
    url: String,
    /// HMAC secret (webhook) or bot token (Telegram).
    #[serde(default)]
    secret: Option<String>,
    /// Telegram chat ID or `@channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chat_id: Option<String>,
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
                s.get_admin_setting("gitlab")?,
                s.get_admin_setting("gitlab_oauth_apps")?,
                s.get_admin_setting("notifications")?,
                s.get_admin_setting("registries")?,
            ))
        })
        .await;
    let (gh_raw, gl_raw, gl_oauth_raw, notif_raw, reg_raw) = match raw {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "cannot load integrations");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let gh_list = parse_github_integrations(gh_raw);
    let github_apps: Vec<serde_json::Value> = gh_list.iter().map(github_integration_json).collect();
    let github = github_apps.first().cloned();

    let cfg = app.config();
    let public_url = cfg
        .admin
        .as_ref()
        .map(|a| a.public_url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());
    let gitlab_webhook_url = format!("{public_url}/v1/webhooks/gitlab");
    let gitlab_oauth_callback_url = format!("{public_url}/admin/gitlab/callback");
    let gitlab_connections: Vec<serde_json::Value> = parse_gitlab_integrations(gl_raw)
        .iter()
        .map(|g| {
            json!({
                "id": g.id,
                "name": g.name,
                "base_url": g.base_url,
                "auth_kind": if g.auth_kind.is_empty() { "pat" } else { &g.auth_kind },
                "username": g.username.as_deref().unwrap_or(""),
                "has_access_token": g.access_token.as_deref().is_some_and(|v| !v.is_empty()),
                "has_webhook_secret": !g.webhook_secret.is_empty(),
            })
        })
        .collect();
    let gitlab_oauth_apps: Vec<serde_json::Value> = parse_gitlab_oauth_apps(gl_oauth_raw)
        .iter()
        .map(|a| {
            json!({
                "base_url": a.base_url,
                "client_id": a.client_id,
                "has_secret": !a.client_secret.is_empty(),
            })
        })
        .collect();

    let notifications: Vec<serde_json::Value> = notif_raw
        .and_then(|s| serde_json::from_str::<Vec<StoredNotification>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|n| {
            json!({
                "name": n.name,
                "kind": n.kind,
                "url": n.url,
                "chat_id": n.chat_id,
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
        "github_apps": github_apps,
        "gitlab_connections": gitlab_connections,
        "gitlab_oauth_apps": gitlab_oauth_apps,
        "gitlab_webhook_url": gitlab_webhook_url,
        "gitlab_oauth_callback_url": gitlab_oauth_callback_url,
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

    let mut list = parse_github_integrations(
        app.with_store(|s| s.get_admin_setting("github"))
            .await
            .ok()
            .flatten(),
    );
    let existing = list.iter().find(|e| e.app_id == body.app_id).cloned();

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
        app_slug: existing.as_ref().and_then(|e| e.app_slug.clone()),
        app_name: existing.as_ref().and_then(|e| e.app_name.clone()),
        html_url: existing.as_ref().and_then(|e| e.html_url.clone()),
        owner_login: existing.as_ref().and_then(|e| e.owner_login.clone()),
        account_login: existing.as_ref().and_then(|e| e.account_login.clone()),
    };

    let audit_app_id = stored.app_id;
    let audit_installation_id = stored.installation_id;
    upsert_github_integration(&mut list, stored);

    let serialized = match serde_json::to_string(&list) {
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
            "app_id": audit_app_id,
            "installation_id": audit_installation_id,
            "private_key_updated": private_key_updated,
            "webhook_secret_updated": webhook_secret_updated,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({ "ok": true, "message": "GitHub App integration saved." }))
}

#[derive(Deserialize, Default)]
struct GithubManifestBody {
    #[serde(default)]
    org: String,
    #[serde(default)]
    api_base: String,
}

async fn integrations_github_manifest_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GithubManifestBody>,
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

    let org = body.org.trim();
    if !org.is_empty() && !is_valid_github_segment(org) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid GitHub organization name.");
    }

    let cfg = app.config();
    let public_url = cfg
        .admin
        .as_ref()
        .map(|a| a.public_url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());

    let host_label = url::Url::parse(&public_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "local".to_owned());
    let app_display_name = if org.is_empty() {
        format!("Deployer ({host_label})")
    } else {
        format!("Deployer {org}")
    }
    .chars()
    .take(34)
    .collect::<String>();

    let state_token = random_hex(24);
    let api_base = {
        let trimmed = body.api_base.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "https://api.github.com".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let pending = PendingGithubManifestState {
        state: state_token.clone(),
        created_at: db_time(now()),
        api_base,
    };
    let serialized = match serde_json::to_string(&pending) {
        Ok(s) => s,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error."),
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("github_manifest_state", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save github manifest state");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    let manifest = json!({
        "name": app_display_name,
        "url": public_url,
        "hook_attributes": {
            "url": format!("{public_url}/v1/webhooks/github"),
            "active": true
        },
        "redirect_url": format!("{public_url}/admin/github/callback"),
        "setup_url": format!("{public_url}/admin/github/install-callback"),
        "setup_on_update": true,
        // Without an organization the App is created on the operator's account
        // and made public, so GitHub's install page lists every account and
        // organization they can install it on. Webhooks from installations
        // elsewhere name repositories no project maps to, so policy denies them.
        "public": org.is_empty(),
        "default_permissions": {
            "metadata": "read",
            "contents": "read",
            "deployments": "write"
        },
        "default_events": ["push", "release", "deployment"]
    });

    let action_url = if org.is_empty() {
        format!("https://github.com/settings/apps/new?state={state_token}")
    } else {
        format!("https://github.com/organizations/{org}/settings/apps/new?state={state_token}")
    };

    json_ok(json!({
        "action_url": action_url,
        "manifest": manifest.to_string(),
        "state": state_token,
    }))
}

#[derive(Deserialize)]
struct GithubCallbackQuery {
    code: String,
    state: String,
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn github_manifest_callback<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(q): Query<GithubCallbackQuery>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => {
            return with_security_headers(
                Redirect::to("/integrations/?github_error=owner_required").into_response(),
            );
        }
    };

    let raw_pending = app
        .with_store(|s| s.get_admin_setting("github_manifest_state"))
        .await
        .ok()
        .flatten();
    let Some(pending) =
        raw_pending.and_then(|s| serde_json::from_str::<PendingGithubManifestState>(&s).ok())
    else {
        return with_security_headers(
            Redirect::to("/integrations/?github_error=invalid_state").into_response(),
        );
    };

    let now_ts = db_time(now());
    let expired = now_ts.saturating_sub(pending.created_at) > GITHUB_MANIFEST_STATE_TTL_SECS;
    if expired || !constant_time_str_eq(&pending.state, q.state.trim()) {
        return with_security_headers(
            Redirect::to("/integrations/?github_error=invalid_state").into_response(),
        );
    }

    // Clear one-time manifest state before exchanging the code.
    let _ = app
        .with_store(move |s| s.set_admin_setting("github_manifest_state", "", now_ts))
        .await;

    let converted = match exchange_app_manifest(&pending.api_base, q.code.trim()).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "GitHub App manifest exchange failed");
            return with_security_headers(
                Redirect::to("/integrations/?github_error=exchange_failed").into_response(),
            );
        }
    };

    let mut list = parse_github_integrations(
        app.with_store(|s| s.get_admin_setting("github"))
            .await
            .ok()
            .flatten(),
    );

    let stored = StoredGithubIntegration {
        app_id: converted.id,
        installation_id: 0,
        private_key_pem: Some(converted.pem),
        webhook_secret: converted.webhook_secret,
        api_base: if pending.api_base == "https://api.github.com" {
            None
        } else {
            Some(pending.api_base.clone())
        },
        app_slug: (!converted.slug.is_empty()).then_some(converted.slug.clone()),
        app_name: (!converted.name.is_empty()).then_some(converted.name.clone()),
        html_url: (!converted.html_url.is_empty()).then_some(converted.html_url.clone()),
        owner_login: converted.owner_login.clone(),
        account_login: None,
    };
    let install_url = stored.install_url();
    let audit_app_id = stored.app_id;
    let audit_app_slug = stored.app_slug.clone();
    let audit_has_secret = stored.webhook_secret.is_some();
    upsert_github_integration(&mut list, stored);

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(_) => {
            return with_security_headers(
                Redirect::to("/integrations/?github_error=save_failed").into_response(),
            );
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("github", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save converted github app");
        return with_security_headers(
            Redirect::to("/integrations/?github_error=save_failed").into_response(),
        );
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.github.manifest_connected",
        "integration",
        "github",
        json!({
            "app_id": audit_app_id,
            "app_slug": audit_app_slug,
            "has_webhook_secret": audit_has_secret,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    let target = install_url.unwrap_or_else(|| "/integrations/?github=created".to_owned());
    with_security_headers(Redirect::to(&target).into_response())
}

#[derive(Deserialize)]
struct GithubInstallCallbackQuery {
    installation_id: u64,
    #[serde(default)]
    setup_action: String,
}

async fn github_install_callback<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(q): Query<GithubInstallCallbackQuery>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => {
            return with_security_headers(
                Redirect::to("/integrations/?github_error=owner_required").into_response(),
            );
        }
    };
    if q.installation_id == 0 {
        return with_security_headers(
            Redirect::to("/integrations/?github_error=invalid_installation").into_response(),
        );
    }

    let mut list = parse_github_integrations(
        app.with_store(|s| s.get_admin_setting("github"))
            .await
            .ok()
            .flatten(),
    );
    if list.is_empty() {
        return with_security_headers(
            Redirect::to("/integrations/?github_error=not_configured").into_response(),
        );
    }

    // Ask GitHub, with each App's own key, which App the installation belongs to
    // and on which account it lives (the operator may have picked an
    // organization on GitHub's install page). Pending Apps are asked first.
    let mut order: Vec<usize> = (0..list.len()).collect();
    order.sort_by_key(|&i| (list[i].installation_id != 0, std::cmp::Reverse(i)));
    let mut verified: Option<(usize, String)> = None;
    for i in order {
        let g = &list[i];
        let Some(pem) = g
            .private_key_pem
            .as_deref()
            .filter(|p| !p.trim().is_empty())
        else {
            continue;
        };
        match installation_account(g.app_id, q.installation_id, pem, g.effective_api_base()).await {
            Ok(login) => {
                verified = Some((i, login));
                break;
            }
            Err(e) => {
                tracing::debug!(app_id = g.app_id, error = %e, "installation lookup failed");
            }
        }
    }

    // Without an answer from GitHub, attach installation_id to the most recently
    // added pending app (installation_id == 0), or if already installed (e.g.
    // "Manage repositories" update), keep the existing entry or update the last app.
    let target_idx = verified.as_ref().map(|(i, _)| *i).unwrap_or_else(|| {
        list.iter()
            .rposition(|g| g.installation_id == 0)
            .or_else(|| {
                list.iter()
                    .position(|g| g.installation_id == q.installation_id)
            })
            .unwrap_or(list.len() - 1)
    });
    list[target_idx].installation_id = q.installation_id;
    let account_login = verified.map(|(_, login)| login);
    if account_login.is_some() {
        list[target_idx].account_login = account_login.clone();
    }
    let updated_app_id = list[target_idx].app_id;

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(_) => {
            return with_security_headers(
                Redirect::to("/integrations/?github_error=save_failed").into_response(),
            );
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("github", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save github installation_id");
        return with_security_headers(
            Redirect::to("/integrations/?github_error=save_failed").into_response(),
        );
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.github.installed",
        "integration",
        "github",
        json!({
            "app_id": updated_app_id,
            "installation_id": q.installation_id,
            "account": account_login,
            "setup_action": q.setup_action,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    with_security_headers(Redirect::to("/integrations/?github=connected").into_response())
}

#[derive(Deserialize, Default)]
struct GithubDisconnectBody {
    #[serde(default)]
    app_id: u64,
}

async fn integrations_github_disconnect_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    body: Option<Json<GithubDisconnectBody>>,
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

    let target_app_id = body.map(|b| b.app_id).unwrap_or(0);
    let serialized = if target_app_id > 0 {
        let mut list = parse_github_integrations(
            app.with_store(|s| s.get_admin_setting("github"))
                .await
                .ok()
                .flatten(),
        );
        list.retain(|g| g.app_id != target_app_id);
        if list.is_empty() {
            String::new()
        } else {
            serde_json::to_string(&list).unwrap_or_default()
        }
    } else {
        String::new()
    };

    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("github", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot clear github integration");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.github.disconnect",
        "integration",
        "github",
        json!({ "app_id": target_app_id }),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({ "ok": true, "message": "GitHub App disconnected." }))
}

async fn integrations_github_repos_get<B: Backends>(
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

    let list = parse_github_integrations(
        app.with_store(|s| s.get_admin_setting("github"))
            .await
            .ok()
            .flatten(),
    );
    let connected_apps: Vec<&StoredGithubIntegration> =
        list.iter().filter(|g| g.is_connected()).collect();
    if connected_apps.is_empty() {
        let first = list.first();
        return json_ok(json!({
            "connected": false,
            "apps_count": 0,
            "app_slug": first.and_then(|g| g.app_slug.as_deref()).unwrap_or(""),
            "app_name": first.and_then(|g| g.app_name.as_deref()).unwrap_or(""),
            "install_url": first.and_then(StoredGithubIntegration::install_url).unwrap_or_default(),
            "repos": [],
        }));
    }

    let mut seen = std::collections::HashSet::new();
    let mut all_repos = Vec::new();
    let mut errors = Vec::new();
    for g in &connected_apps {
        let pem = g.private_key_pem.as_deref().unwrap_or("");
        match list_installation_repos(g.app_id, g.installation_id, pem, g.effective_api_base())
            .await
        {
            Ok(repos) => {
                for r in repos {
                    if seen.insert(r.full_name.clone()) {
                        all_repos.push(r);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(app_id = g.app_id, error = %e, "cannot list GitHub installation repositories");
                errors.push(e);
            }
        }
    }
    all_repos.sort_by(|a, b| a.full_name.cmp(&b.full_name));

    let first = connected_apps[0];
    let mut payload = json!({
        "connected": true,
        "apps_count": connected_apps.len(),
        "app_slug": first.app_slug.as_deref().unwrap_or(""),
        "app_name": first.app_name.as_deref().unwrap_or(""),
        "install_url": first.install_url().unwrap_or_default(),
        "repos": all_repos,
    });
    if !errors.is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("error".to_owned(), json!(errors.join("; ")));
    }
    json_ok(payload)
}

async fn integrations_github_branches_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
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
    if !is_valid_github_segment(&owner) || !is_valid_github_segment(&repo) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid repository name.");
    }

    let list = parse_github_integrations(
        app.with_store(|s| s.get_admin_setting("github"))
            .await
            .ok()
            .flatten(),
    );
    let mut connected_apps: Vec<&StoredGithubIntegration> =
        list.iter().filter(|g| g.is_connected()).collect();
    if connected_apps.is_empty() {
        return json_ok(json!({ "branches": [] }));
    }

    // Try matching owner_login first so we avoid extra API calls when multiple orgs are connected.
    connected_apps.sort_by_key(|g| {
        !g.repo_account()
            .is_some_and(|login| login.eq_ignore_ascii_case(&owner))
    });

    let mut last_err = None;
    for g in connected_apps {
        let pem = g.private_key_pem.as_deref().unwrap_or("");
        match list_repo_branches(
            g.app_id,
            g.installation_id,
            pem,
            g.effective_api_base(),
            &owner,
            &repo,
        )
        .await
        {
            Ok(branches) => return json_ok(json!({ "branches": branches })),
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    if let Some(e) = last_err {
        tracing::warn!(error = %e, owner = %owner, repo = %repo, "cannot list GitHub branches");
        json_ok(json!({ "branches": [], "error": e }))
    } else {
        json_ok(json!({ "branches": [] }))
    }
}

// --- GitLab Integrations (gitlab.com & self-hosted, multi-connection) -------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGitlabIntegration {
    id: String,
    name: String,
    base_url: String,
    #[serde(default)]
    auth_kind: String, // "oauth" | "pat"
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    webhook_secret: String,
}

impl StoredGitlabIntegration {
    fn gitlab_auth(&self) -> Option<GitLabAuth<'_>> {
        let tok = self
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())?;
        if self.auth_kind == "oauth" {
            Some(GitLabAuth::OAuth(tok))
        } else {
            Some(GitLabAuth::Pat(tok))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingGitlabOAuthState {
    state: String,
    created_at: i64,
    name: String,
    base_url: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

fn parse_gitlab_integrations(raw: Option<String>) -> Vec<StoredGitlabIntegration> {
    let Some(s) = raw else {
        return Vec::new();
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(list) = serde_json::from_str::<Vec<StoredGitlabIntegration>>(trimmed) {
        return list;
    }
    if let Ok(single) = serde_json::from_str::<StoredGitlabIntegration>(trimmed) {
        return vec![single];
    }
    Vec::new()
}

fn slugify_gitlab_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.') && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        format!("gitlab-{}", random_hex(4))
    } else {
        trimmed.chars().take(48).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGitlabOAuthApp {
    base_url: String,
    client_id: String,
    client_secret: String,
}

fn parse_gitlab_oauth_apps(raw: Option<String>) -> Vec<StoredGitlabOAuthApp> {
    let Some(s) = raw else {
        return Vec::new();
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<StoredGitlabOAuthApp>>(trimmed).unwrap_or_default()
}

#[derive(Deserialize)]
struct GitlabOAuthStartBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
}

async fn integrations_gitlab_oauth_start_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GitlabOAuthStartBody>,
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

    let base_url = {
        let trimmed = body.base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "https://gitlab.com".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GitLab Base URL must start with https:// or http://.",
        );
    }

    let mut saved_apps = parse_gitlab_oauth_apps(
        app.with_store(|s| s.get_admin_setting("gitlab_oauth_apps"))
            .await
            .ok()
            .flatten(),
    );
    let existing_app = saved_apps
        .iter()
        .find(|a| a.base_url.eq_ignore_ascii_case(&base_url))
        .cloned();

    let provided_id = body.client_id.trim();
    let provided_secret = body.client_secret.trim();
    let (client_id, client_secret) = if !provided_id.is_empty() && !provided_secret.is_empty() {
        let entry = StoredGitlabOAuthApp {
            base_url: base_url.clone(),
            client_id: provided_id.to_owned(),
            client_secret: provided_secret.to_owned(),
        };
        if let Some(pos) = saved_apps
            .iter()
            .position(|a| a.base_url.eq_ignore_ascii_case(&base_url))
        {
            saved_apps[pos] = entry;
        } else {
            saved_apps.push(entry);
        }
        if let Ok(serialized_apps) = serde_json::to_string(&saved_apps) {
            let at = db_time(now());
            let _ = app
                .with_store(move |s| s.set_admin_setting("gitlab_oauth_apps", &serialized_apps, at))
                .await;
        }
        (provided_id.to_owned(), provided_secret.to_owned())
    } else if let Some(saved) = existing_app {
        (saved.client_id, saved.client_secret)
    } else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GitLab OAuth Application ID and Secret are required for this instance.",
        );
    };

    let name = {
        let trimmed = body.name.trim();
        if trimmed.is_empty() {
            "GitLab".to_owned()
        } else {
            trimmed.chars().take(80).collect()
        }
    };

    let cfg = app.config();
    let public_url = cfg
        .admin
        .as_ref()
        .map(|a| a.public_url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());
    let redirect_uri = format!("{public_url}/admin/gitlab/callback");
    let state_token = random_hex(24);
    let pending = PendingGitlabOAuthState {
        state: state_token.clone(),
        created_at: db_time(now()),
        name,
        base_url: base_url.clone(),
        client_id: client_id.clone(),
        client_secret,
        redirect_uri: redirect_uri.clone(),
    };
    let serialized = match serde_json::to_string(&pending) {
        Ok(s) => s,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error."),
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("gitlab_oauth_state", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save gitlab oauth state");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    let mut auth_url = match url::Url::parse(&format!("{base_url}/oauth/authorize")) {
        Ok(u) => u,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid GitLab Base URL."),
    };
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("state", &state_token)
        .append_pair("scope", "api read_api");

    json_ok(json!({
        "authorize_url": auth_url.to_string(),
        "state": state_token,
        "redirect_uri": redirect_uri,
    }))
}

#[derive(Deserialize)]
struct GitlabOAuthDeleteBody {
    base_url: String,
}

async fn integrations_gitlab_oauth_delete_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GitlabOAuthDeleteBody>,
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

    let target = body.base_url.trim().trim_end_matches('/');
    let mut saved_apps = parse_gitlab_oauth_apps(
        app.with_store(|s| s.get_admin_setting("gitlab_oauth_apps"))
            .await
            .ok()
            .flatten(),
    );
    saved_apps.retain(|a| !a.base_url.eq_ignore_ascii_case(target));
    let serialized = if saved_apps.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&saved_apps).unwrap_or_default()
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("gitlab_oauth_apps", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot delete gitlab oauth app");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.gitlab.oauth_app_delete",
        "integration",
        target,
        json!({}),
    )
    .await;

    json_ok(json!({ "ok": true, "message": "Saved GitLab OAuth App removed." }))
}

#[derive(Deserialize)]
struct GitlabOAuthCallbackQuery {
    code: String,
    state: String,
}

async fn gitlab_oauth_callback<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(q): Query<GitlabOAuthCallbackQuery>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => {
            return with_security_headers(
                Redirect::to("/integrations/?gitlab_error=owner_required").into_response(),
            );
        }
    };

    let raw_pending = app
        .with_store(|s| s.get_admin_setting("gitlab_oauth_state"))
        .await
        .ok()
        .flatten();
    let Some(pending) =
        raw_pending.and_then(|s| serde_json::from_str::<PendingGitlabOAuthState>(&s).ok())
    else {
        return with_security_headers(
            Redirect::to("/integrations/?gitlab_error=invalid_state").into_response(),
        );
    };

    let now_ts = db_time(now());
    let expired = now_ts.saturating_sub(pending.created_at) > GITHUB_MANIFEST_STATE_TTL_SECS;
    if expired || !constant_time_str_eq(&pending.state, q.state.trim()) {
        return with_security_headers(
            Redirect::to("/integrations/?gitlab_error=invalid_state").into_response(),
        );
    }

    let _ = app
        .with_store(move |s| s.set_admin_setting("gitlab_oauth_state", "", now_ts))
        .await;

    let tokens = match exchange_oauth_code(
        &pending.base_url,
        &pending.client_id,
        &pending.client_secret,
        q.code.trim(),
        &pending.redirect_uri,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "GitLab OAuth token exchange failed");
            return with_security_headers(
                Redirect::to("/integrations/?gitlab_error=exchange_failed").into_response(),
            );
        }
    };

    let username =
        fetch_gitlab_username(&pending.base_url, GitLabAuth::OAuth(&tokens.access_token)).await;
    let display_name = match &username {
        Some(u) if pending.name == "GitLab" => format!("GitLab (@{u})"),
        _ => pending.name.clone(),
    };
    let id = slugify_gitlab_id(&format!(
        "{}-{}",
        display_name,
        username.as_deref().unwrap_or("oauth")
    ));

    let mut list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    let existing_secret = list
        .iter()
        .find(|g| g.id == id)
        .map(|g| g.webhook_secret.clone())
        .filter(|s| !s.is_empty());

    let entry = StoredGitlabIntegration {
        id: id.clone(),
        name: display_name,
        base_url: pending.base_url.clone(),
        auth_kind: "oauth".to_owned(),
        username: username.clone(),
        access_token: Some(tokens.access_token),
        refresh_token: tokens.refresh_token,
        webhook_secret: existing_secret.unwrap_or_else(|| random_hex(32)),
    };
    if let Some(pos) = list.iter().position(|g| g.id == id) {
        list[pos] = entry;
    } else {
        list.push(entry);
    }

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(_) => {
            return with_security_headers(
                Redirect::to("/integrations/?gitlab_error=save_failed").into_response(),
            );
        }
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("gitlab", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save gitlab oauth connection");
        return with_security_headers(
            Redirect::to("/integrations/?gitlab_error=save_failed").into_response(),
        );
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.gitlab.oauth_connected",
        "integration",
        &id,
        json!({
            "base_url": pending.base_url,
            "username": username,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    with_security_headers(Redirect::to("/integrations/?gitlab=connected").into_response())
}

#[derive(Deserialize)]
struct GitlabIntegrationBody {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    webhook_secret: String,
}

async fn integrations_gitlab_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GitlabIntegrationBody>,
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

    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GitLab connection name must be between 1 and 80 characters.",
        );
    }
    let base_url = {
        let trimmed = body.base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "https://gitlab.com".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GitLab Base URL must start with https:// or http://.",
        );
    }

    let id = if body.id.trim().is_empty() {
        slugify_gitlab_id(name)
    } else {
        slugify_gitlab_id(body.id.trim())
    };

    let mut list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    let existing = list.iter().find(|g| g.id == id).cloned();

    let access_token_updated = !body.access_token.trim().is_empty();
    let access_token = if access_token_updated {
        Some(body.access_token.trim().to_owned())
    } else {
        existing.as_ref().and_then(|e| e.access_token.clone())
    };

    let (webhook_secret, generated_secret) = if !body.webhook_secret.trim().is_empty() {
        (body.webhook_secret.trim().to_owned(), false)
    } else if let Some(prev) = existing.as_ref().filter(|e| !e.webhook_secret.is_empty()) {
        (prev.webhook_secret.clone(), false)
    } else {
        (random_hex(32), true)
    };

    let revealed_secret = if generated_secret || !body.webhook_secret.trim().is_empty() {
        Some(webhook_secret.clone())
    } else {
        None
    };

    let entry = StoredGitlabIntegration {
        id: id.clone(),
        name: name.to_owned(),
        base_url: base_url.clone(),
        auth_kind: "pat".to_owned(),
        username: existing.as_ref().and_then(|e| e.username.clone()),
        access_token,
        refresh_token: None,
        webhook_secret,
    };
    if let Some(pos) = list.iter().position(|g| g.id == id) {
        list[pos] = entry;
    } else {
        list.push(entry);
    }

    let serialized = match serde_json::to_string(&list) {
        Ok(s) => s,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error."),
    };
    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("gitlab", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot save gitlab integration");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.gitlab.upsert",
        "integration",
        &id,
        json!({
            "name": name,
            "base_url": base_url,
            "access_token_updated": access_token_updated,
        }),
    )
    .await;

    app.sync_managed_overlay().await;

    let cfg = app.config();
    let public_url = cfg
        .admin
        .as_ref()
        .map(|a| a.public_url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());

    json_ok(json!({
        "ok": true,
        "id": id,
        "webhook_url": format!("{public_url}/v1/webhooks/gitlab"),
        "webhook_secret": revealed_secret,
        "message": format!("GitLab connection '{name}' saved."),
    }))
}

async fn integrations_gitlab_delete_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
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

    let mut list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    list.retain(|g| g.id != id);
    let serialized = if list.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&list).unwrap_or_default()
    };

    let at = db_time(now());
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("gitlab", &serialized, at))
        .await
    {
        tracing::error!(error = %e, "cannot delete gitlab integration");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "integration.gitlab.delete",
        "integration",
        &id,
        json!({}),
    )
    .await;

    app.sync_managed_overlay().await;

    json_ok(json!({ "ok": true, "message": "GitLab connection removed." }))
}

async fn integrations_gitlab_projects_get<B: Backends>(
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

    let list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    if list.is_empty() {
        return json_ok(json!({
            "connected": false,
            "connections_count": 0,
            "projects": [],
        }));
    }

    let mut seen = std::collections::HashSet::new();
    let mut all_projects = Vec::new();
    let mut errors = Vec::new();
    for g in &list {
        let Some(gl_auth) = g.gitlab_auth() else {
            continue;
        };
        match list_gitlab_projects(&g.base_url, gl_auth).await {
            Ok(projects) => {
                for p in projects {
                    let key = format!("{}::{}", p.base_url, p.path_with_namespace);
                    if seen.insert(key) {
                        all_projects.push(p);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(gitlab_id = %g.id, error = %e, "cannot list GitLab projects");
                errors.push(e);
            }
        }
    }
    all_projects.sort_by(|a, b| a.path_with_namespace.cmp(&b.path_with_namespace));

    let mut payload = json!({
        "connected": true,
        "connections_count": list.len(),
        "projects": all_projects,
    });
    if !errors.is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("error".to_owned(), json!(errors.join("; ")));
    }
    json_ok(payload)
}

#[derive(Deserialize)]
struct GitlabBranchesQuery {
    project: String,
}

async fn integrations_gitlab_branches_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(q): Query<GitlabBranchesQuery>,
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
    let project = q.project.trim();
    if !is_valid_gitlab_project_path(project) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid GitLab project path.");
    }

    let list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    let mut last_err = None;
    for g in list {
        let Some(gl_auth) = g.gitlab_auth() else {
            continue;
        };
        match list_gitlab_branches(&g.base_url, gl_auth, project).await {
            Ok(branches) => return json_ok(json!({ "branches": branches })),
            Err(e) => last_err = Some(e),
        }
    }
    if let Some(e) = last_err {
        json_ok(json!({ "branches": [], "error": e }))
    } else {
        json_ok(json!({ "branches": [] }))
    }
}

#[derive(Deserialize)]
struct GitlabRegisterWebhookBody {
    project: String,
    #[serde(default)]
    connection_id: String,
}

async fn integrations_gitlab_register_webhook_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<GitlabRegisterWebhookBody>,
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
    let project = body.project.trim();
    if !is_valid_gitlab_project_path(project) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid GitLab project path.");
    }

    let list = parse_gitlab_integrations(
        app.with_store(|s| s.get_admin_setting("gitlab"))
            .await
            .ok()
            .flatten(),
    );
    let target_conn = if !body.connection_id.trim().is_empty() {
        list.into_iter().find(|g| g.id == body.connection_id.trim())
    } else {
        list.into_iter().find(|g| g.gitlab_auth().is_some())
    };
    let Some(conn) = target_conn else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "No GitLab connection with an access token is configured.",
        );
    };
    let Some(gl_auth) = conn.gitlab_auth() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Selected GitLab connection has no access token.",
        );
    };

    let cfg = app.config();
    let public_url = cfg
        .admin
        .as_ref()
        .map(|a| a.public_url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());
    let hook_url = format!("{public_url}/v1/webhooks/gitlab");

    match register_gitlab_webhook(
        &conn.base_url,
        gl_auth,
        project,
        &hook_url,
        &conn.webhook_secret,
    )
    .await
    {
        Ok(hook_id) => {
            record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "integration.gitlab.webhook_register",
                "integration",
                &conn.id,
                json!({
                    "project": project,
                    "hook_id": hook_id,
                }),
            )
            .await;
            json_ok(json!({
                "ok": true,
                "hook_id": hook_id,
                "message": format!("Registered GitLab webhook on '{project}' (hook #{hook_id})."),
            }))
        }
        Err(e) => json_error(StatusCode::BAD_GATEWAY, &e),
    }
}

#[derive(Deserialize)]
struct NotificationsBody {
    notifications: Vec<StoredNotification>,
}

async fn integrations_notifications_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(mut body): Json<NotificationsBody>,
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

    // The list endpoint never returns secrets, so the UI re-posts existing
    // channels without them: keep the stored secret of the same name and kind.
    let stored = match app
        .with_store(|s| s.get_admin_setting("notifications"))
        .await
    {
        Ok(raw) => raw
            .and_then(|s| serde_json::from_str::<Vec<StoredNotification>>(&s).ok())
            .unwrap_or_default(),
        Err(e) => {
            tracing::error!(error = %e, "cannot load notifications");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    for n in &mut body.notifications {
        if n.secret.as_deref().is_none_or(|v| v.is_empty())
            && let Some(old) = stored.iter().find(|o| o.name == n.name && o.kind == n.kind)
        {
            n.secret.clone_from(&old.secret);
        }
    }

    for n in &body.notifications {
        if n.name.trim().is_empty() || !NOTIFICATION_KINDS.contains(&n.kind.as_str()) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Each notification needs a name and a known kind (webhook, slack, teams, discord, google_chat or telegram).",
            );
        }
        if n.kind == "telegram" {
            let chat_ok = n.chat_id.as_deref().is_some_and(|c| {
                let digits = c.strip_prefix('-').unwrap_or(c);
                let numeric = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
                let channel = c.strip_prefix('@').is_some_and(|u| {
                    (5..=32).contains(&u.len())
                        && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                });
                numeric || channel
            });
            if !chat_ok {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Telegram needs a numeric chat ID or a public @channel.",
                );
            }
            if n.secret.as_deref().is_none_or(|t| t.trim().is_empty()) {
                return json_error(StatusCode::BAD_REQUEST, "Telegram needs a bot token.");
            }
        } else if !(n.url.starts_with("https://") || n.url.starts_with("http://")) {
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

    // Deliver to the new list right away, no restart needed.
    app.load_ui_notifications().await;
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

/// Checks a ref / version pattern exactly as the runtime compiles it
/// (`VersionPattern`: anchored with `^…$`, Rust `regex` syntax).
fn check_pattern(pattern: &str) -> Result<(), String> {
    VersionPattern::try_from(pattern.to_owned()).map(|_| ())
}

/// Validates the parts of a UI-managed deploy config that the runtime would
/// otherwise drop or (for trigger ref patterns) silently widen. Returns a
/// message suitable for the operator.
fn validate_project_config(config: &serde_json::Value) -> Result<(), String> {
    let non_empty_str = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let env_ok = |env: &str, what: &str| {
        Name::try_from(env.to_owned()).map(|_| ()).map_err(|_| {
            format!(
                "{what} {env:?} must be lowercase letters, digits and inner '-' (e.g. production)."
            )
        })
    };

    if let Some(env) = non_empty_str(config.get("default_environment")) {
        env_ok(&env, "Environment")?;
    }
    if let Some(p) = non_empty_str(config.get("version_pattern")) {
        check_pattern(&p).map_err(|e| format!("Fetch: {e}"))?;
    }
    if let Some(fetches) = config.get("fetches").and_then(serde_json::Value::as_array) {
        for (i, f) in fetches.iter().enumerate() {
            if let Some(p) = non_empty_str(f.get("version_pattern")) {
                check_pattern(&p).map_err(|e| format!("Fetch {}: {e}", i + 1))?;
            }
        }
    }
    if let Some(triggers) = config.get("triggers").and_then(serde_json::Value::as_array) {
        for (i, t) in triggers.iter().enumerate() {
            if let Some(p) = non_empty_str(t.get("ref_pattern")) {
                check_pattern(&p).map_err(|e| format!("Trigger {}: {e}", i + 1))?;
            }
            if let Some(sub) = non_empty_str(t.get("sub"))
                && let Some(problem) = deployer_config::sub_pattern_error(&sub)
            {
                return Err(format!("Trigger {}: OIDC subject: {problem}.", i + 1));
            }
            if let Some(role) = non_empty_str(t.get("min_role"))
                && deployer_config::AdminRole::parse(&role).is_none()
            {
                return Err(format!(
                    "Trigger {}: who may dispatch must be member, admin or owner.",
                    i + 1
                ));
            }
        }
    }
    if let Some(deliveries) = config
        .get("deliveries")
        .and_then(serde_json::Value::as_array)
    {
        for d in deliveries {
            if let Some(env) = non_empty_str(d.get("environment")) {
                env_ok(&env, "Delivery environment")?;
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct PatternCheckBody {
    pattern: String,
}

/// Lets the UI validate a pattern with the server's regex engine while the
/// operator types, instead of the browser's (which accepts look-around etc.).
async fn patterns_check<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<PatternCheckBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    if body.pattern.len() > 512 {
        return json_ok(json!({ "valid": false, "error": "Pattern is too long (max 512)." }));
    }
    match check_pattern(body.pattern.trim()) {
        Ok(()) => json_ok(json!({ "valid": true })),
        Err(e) => json_ok(json!({ "valid": false, "error": e })),
    }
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
    let source = app.config_source();
    let yaml_projects: Vec<serde_json::Value> = cfg
        .projects
        .iter()
        .map(|(name, proj)| {
            let envs: Vec<String> = proj.environments.keys().map(ToString::to_string).collect();
            // The project's YAML as written in the file (it only names secret env vars).
            let yaml = source
                .as_ref()
                .and_then(|s| s.projects_yaml.get(name.as_str()).cloned());
            json!({
                "name": name.to_string(),
                "source": "yaml",
                "image": proj.artifact.image,
                "version_pattern": proj.artifact.version_pattern.as_str(),
                "environments": envs,
                "yaml": yaml,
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
        // For the CI snippet of OIDC triggers: the audience UI-made triggers
        // expect and the issuers the config file declares (name → URL).
        "oidc_audience": crate::runtime_overlay::default_oidc_audience(&cfg),
        "oidc_issuers": cfg
            .issuers
            .iter()
            .map(|(name, issuer)| (name.to_string(), issuer.url.clone()))
            .collect::<std::collections::BTreeMap<_, _>>(),
        // File name only: the panel must not reveal the server's directory layout.
        "config_file": source
            .as_ref()
            .and_then(|s| s.path.file_name())
            .map(|n| n.to_string_lossy().into_owned()),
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
    if Name::try_from(name.clone()).is_err() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Deploy slug must be lowercase letters and digits, optionally joined by '-' (e.g. web-api).",
        );
    }
    if let Err(msg) = validate_project_config(&body.config) {
        return json_error(StatusCode::BAD_REQUEST, &msg);
    }
    if let Err(resp) = require_secrets(&app, fetch_secrets(&body.config)).await {
        return resp;
    }

    let rec = ManagedProjectRecord {
        name: name.clone(),
        config_json: body.config.to_string(),
        updated_at: db_time(now()),
        updated_by: auth.session.email.clone(),
    };
    let lookup = name.clone();
    let previous = match app
        .with_store(move |s| {
            let previous = s
                .list_managed_projects()?
                .into_iter()
                .find(|p| p.name == lookup)
                .map(|p| p.config_json);
            s.upsert_managed_project(&rec)?;
            Ok(previous)
        })
        .await
    {
        Ok(previous) => previous,
        Err(e) => {
            tracing::error!(error = %e, "cannot save managed project");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    // Targets this deploy stopped using.
    let kept = delivery_targets(&body.config);
    let dropped: BTreeSet<String> = previous
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .map(|v| delivery_targets(&v))
        .unwrap_or_default()
        .difference(&kept)
        .cloned()
        .collect();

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

    prune_unused_targets(&app, &auth.session.email, auth.role.as_str(), dropped).await;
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
        .with_store(move |s| {
            let previous = s
                .list_managed_projects()?
                .into_iter()
                .find(|p| p.name == name_store)
                .map(|p| p.config_json);
            Ok(s.delete_managed_project(&name_store)?.then_some(previous))
        })
        .await
    {
        Ok(Some(previous)) => {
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
            let used = previous
                .as_deref()
                .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                .map(|v| delivery_targets(&v))
                .unwrap_or_default();
            prune_unused_targets(&app, &auth.session.email, auth.role.as_str(), used).await;
            app.sync_managed_overlay().await;
            json_ok(json!({ "ok": true, "message": format!("Deleted project '{name}'.") }))
        }
        Ok(None) => json_error(StatusCode::NOT_FOUND, "Project not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete project");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

// --- Managed secrets (Keys → Secrets) ----------------------------------------

/// Upper bound for a stored secret value.
const MAX_SECRET_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
struct UpsertSecretBody {
    name: String,
    value: String,
}

/// Secrets a deploy config's fetches reference (`auth_secret`).
fn fetch_secrets(config: &serde_json::Value) -> Vec<String> {
    config
        .get("fetches")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| f.get("auth_secret").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Fails with a 400 response naming the first secret that does not exist.
async fn require_secrets<B: Backends>(
    app: &Arc<App<B>>,
    names: impl IntoIterator<Item = String>,
) -> Result<(), Response> {
    let names: Vec<String> = names.into_iter().collect();
    if names.is_empty() {
        return Ok(());
    }
    let known = app
        .with_store(|s| s.list_managed_secrets())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "cannot list managed secrets");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        })?;
    match names.iter().find(|n| !known.iter().any(|k| &k.name == *n)) {
        Some(missing) => Err(json_error(
            StatusCode::BAD_REQUEST,
            &format!("Secret '{missing}' does not exist."),
        )),
        None => Ok(()),
    }
}

/// Where each secret is used: `secret name -> ["deploy web-app (fetch)", ...]`.
fn secret_usage(
    projects: &[ManagedProjectRecord],
    targets: &[ManagedTargetRecord],
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut usage: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for p in projects {
        if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(&p.config_json) {
            for name in fetch_secrets(&cfg) {
                usage
                    .entry(name)
                    .or_default()
                    .push(format!("{} (fetch)", p.name));
            }
        }
    }
    for t in targets {
        if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(&t.config_json)
            && let Some(name) = cfg
                .get("secret_ref")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            usage
                .entry(name.to_owned())
                .or_default()
                .push(format!("{} (target)", t.name));
        }
    }
    usage
}

async fn secrets_list<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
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
    let listed = app
        .with_store(|s| {
            Ok((
                s.list_managed_secrets()?,
                s.list_managed_projects()?,
                s.list_managed_targets()?,
            ))
        })
        .await;
    match listed {
        Ok((secrets, projects, targets)) => {
            let usage = secret_usage(&projects, &targets);
            // Values never leave the server: names and metadata only.
            let items: Vec<serde_json::Value> = secrets
                .into_iter()
                .map(|m| {
                    json!({
                        "name": m.name,
                        "updated_at": m.updated_at,
                        "updated_by": m.updated_by,
                        "used_by": usage.get(&m.name).cloned().unwrap_or_default(),
                    })
                })
                .collect();
            json_ok(json!({ "secrets": items }))
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot list managed secrets");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn secrets_upsert<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpsertSecretBody>,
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
            "Secret name must be 1–48 lowercase letters, digits, '-' or '_'.",
        );
    }
    let value = body.value;
    if value.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "The secret value is empty.");
    }
    if value.len() > MAX_SECRET_BYTES {
        return json_error(
            StatusCode::BAD_REQUEST,
            "The secret value is longer than 8 KiB.",
        );
    }
    // Values end up in HTTP headers: no control characters (CR/LF would let a
    // value inject extra headers).
    if value.chars().any(char::is_control) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "The secret value must not contain line breaks or other control characters.",
        );
    }

    let actor = auth.session.email.clone();
    let stored_name = name.clone();
    let replaced = app
        .with_store(move |s| {
            let existed = s
                .list_managed_secrets()?
                .iter()
                .any(|m| m.name == stored_name);
            s.upsert_managed_secret(&stored_name, &value, db_time(now()), &actor)?;
            Ok(existed)
        })
        .await;
    let replaced = match replaced {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "cannot save managed secret");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "secret.upsert",
        "secret",
        &name,
        json!({ "replaced": replaced }),
    )
    .await;
    app.sync_managed_overlay().await;

    json_ok(json!({
        "ok": true,
        "message": if replaced {
            format!("Replaced the value of secret '{name}'.")
        } else {
            format!("Saved secret '{name}'.")
        },
    }))
}

async fn secrets_delete<B: Backends>(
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

    // Checked and deleted in one store call: nothing can start using the
    // secret in between.
    let lookup = name.clone();
    let outcome = app
        .with_store(move |s| {
            let usage = secret_usage(&s.list_managed_projects()?, &s.list_managed_targets()?);
            if let Some(users) = usage.get(&lookup) {
                return Ok(Err(users.clone()));
            }
            Ok(Ok(s.delete_managed_secret(&lookup)?))
        })
        .await;
    match outcome {
        Ok(Ok(true)) => {
            record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "secret.delete",
                "secret",
                &name,
                json!({}),
            )
            .await;
            app.sync_managed_overlay().await;
            json_ok(json!({ "ok": true, "message": format!("Deleted secret '{name}'.") }))
        }
        Ok(Ok(false)) => json_error(StatusCode::NOT_FOUND, "Secret not found."),
        Ok(Err(users)) => json_error(
            StatusCode::CONFLICT,
            &format!("Secret '{name}' is in use by {}.", users.join(", ")),
        ),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete secret");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

/// Names of the managed targets a UI-managed deploy config delivers to.
fn delivery_targets(config: &serde_json::Value) -> BTreeSet<String> {
    crate::runtime_overlay::extract_deliveries(config)
        .into_iter()
        .map(|(_, target)| target)
        .filter(|t| !t.is_empty())
        .collect()
}

/// Managed targets belong to the deploys that use them: of `candidates`
/// (targets a deploy just stopped using), every one that no deploy uses any
/// more is deleted, and each deletion is audited. Checking and deleting run in
/// one store call, so a deploy saved meanwhile cannot lose a target it uses.
async fn prune_unused_targets<B: Backends>(
    app: &Arc<App<B>>,
    actor: &str,
    role: &str,
    candidates: BTreeSet<String>,
) {
    if candidates.is_empty() {
        return;
    }
    let deleted = app
        .with_store(move |s| {
            let mut in_use = BTreeSet::new();
            for p in s.list_managed_projects()? {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&p.config_json) {
                    in_use.extend(delivery_targets(&v));
                }
            }
            let mut deleted = Vec::new();
            for name in candidates.into_iter().filter(|n| !in_use.contains(n)) {
                if s.delete_managed_target(&name)? {
                    deleted.push(name);
                }
            }
            Ok(deleted)
        })
        .await;
    match deleted {
        Ok(names) => {
            for name in names {
                record_audit_event(
                    app,
                    actor,
                    role,
                    "target.delete",
                    "target",
                    &name,
                    json!({ "reason": "no deploy uses it" }),
                )
                .await;
            }
        }
        Err(e) => tracing::error!(error = %e, "cannot prune unused targets"),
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
