//! JSON API for the admin SPA (`/api/admin/...`).
//!
//! Shares the same `HttpOnly; SameSite=Lax` session cookie, `X-CSRF-Token`
//! header check on mutations, `core/policy` RBAC, and rate limiting as the
//! server-rendered admin routes.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use deployer_artifact::Digest;
use deployer_config::{AdminRole, SmtpTls};
use deployer_policy::{AdminAction, AdminDenial, authorize_admin, authorize_admin_login};
use deployer_store::{
    AdminUser, DenialRecord, DeployFilter, DeployRecord, NewDeploy, Status, StoreError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::mailer::{Mailer, SmtpSettings};
use crate::pipeline::{self, Accepted};
use crate::{App, Backends};

use super::passkey_info::{PasskeyKind, passkey_kind, provider_name};

use super::{
    DASHBOARD_DENIAL_LIMIT, DASHBOARD_DEPLOY_LIMIT, MAX_OTP_ATTEMPTS, OTP_TTL_SECS, PendingSetup,
    SessionAuth, check_csrf_header, clear_session_cookie, constant_time_eq,
    create_session_and_cookie, db_time, extract_session_cookie, generate_otp_code, hash_otp,
    is_setup_mode, json_error, load_session_for, load_smtp_settings, lookup_user_role,
    non_empty_trimmed, normalize_email, now, parse_smtp_tls, random_hex, sha256_hex,
    too_many_requests_json, validate_passkey_name, with_security_headers,
};

pub(super) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    Router::new()
        .route("/api/admin/state", get(state_get::<B>))
        .route("/api/admin/setup/start", post(setup_start::<B>))
        .route("/api/admin/setup/verify", post(setup_verify::<B>))
        .route("/api/admin/auth/otp/request", post(otp_request::<B>))
        .route("/api/admin/auth/otp/verify", post(otp_verify::<B>))
        .route("/api/admin/auth/logout", post(logout::<B>))
        .route("/api/admin/dashboard", get(dashboard_get::<B>))
        .route("/api/admin/deploys/dispatch", post(deploy_dispatch::<B>))
        .route("/api/admin/deploys/{id}", get(deploy_detail_get::<B>))
        .route("/api/admin/deploys/{id}/cancel", post(deploy_cancel::<B>))
        .route(
            "/api/admin/deploys/{id}/rollback",
            post(deploy_rollback::<B>),
        )
        .route("/api/admin/users", get(users_get::<B>).post(users_add::<B>))
        .route("/api/admin/users/role", post(users_role::<B>))
        .route("/api/admin/users/delete", post(users_delete::<B>))
        .route("/api/admin/settings", get(settings_get::<B>))
        .route("/api/admin/settings/smtp", post(settings_smtp_post::<B>))
        .route("/api/admin/passkeys", get(passkeys_get::<B>))
        .route("/api/admin/passkeys/{id}/rename", post(passkey_rename::<B>))
        .route("/api/admin/passkeys/{id}/delete", post(passkey_delete::<B>))
}

fn json_ok<T: Serialize>(body: T) -> Response {
    with_security_headers((StatusCode::OK, Json(body)).into_response())
}

fn smtp_tls_str(tls: SmtpTls) -> &'static str {
    match tls {
        SmtpTls::Starttls => "starttls",
        SmtpTls::Tls => "tls",
        SmtpTls::None => "none",
    }
}

fn role_str(role: AdminRole) -> &'static str {
    role.as_str()
}

fn status_str(status: Status) -> &'static str {
    status.as_str()
}

// --- DTOs -------------------------------------------------------------------

#[derive(Serialize)]
struct SessionUserDto {
    email: String,
    role: &'static str,
    csrf_token: String,
}

#[derive(Serialize)]
struct SetupDefaultsDto {
    owner_email: String,
    smtp_host: String,
    smtp_port: u16,
    smtp_from: String,
    smtp_username: String,
    smtp_tls: &'static str,
}

#[derive(Serialize)]
struct DeployDto {
    id: i64,
    project: String,
    environment: String,
    version: String,
    digest: Option<String>,
    issuer: String,
    subject: Option<String>,
    status: &'static str,
    error: Option<String>,
    requested_at: i64,
    finished_at: Option<i64>,
}

impl From<&DeployRecord> for DeployDto {
    fn from(d: &DeployRecord) -> Self {
        Self {
            id: d.id,
            project: d.project.clone(),
            environment: d.environment.clone(),
            version: d.version.clone(),
            digest: d.digest.clone(),
            issuer: d.issuer.clone(),
            subject: d.subject.clone(),
            status: status_str(d.status),
            error: d.error.clone(),
            requested_at: d.requested_at,
            finished_at: d.finished_at,
        }
    }
}

#[derive(Serialize)]
struct EnvironmentDto {
    project: String,
    environment: String,
    current: Option<DeployDto>,
}

#[derive(Serialize)]
struct DenialDto {
    id: i64,
    at: i64,
    issuer: String,
    subject: Option<String>,
    project: String,
    environment: String,
    version: Option<String>,
    reason: String,
}

impl From<&DenialRecord> for DenialDto {
    fn from(d: &DenialRecord) -> Self {
        Self {
            id: d.id,
            at: d.at,
            issuer: d.issuer.clone(),
            subject: d.subject.clone(),
            project: d.project.clone(),
            environment: d.environment.clone(),
            version: d.version.clone(),
            reason: d.reason.clone(),
        }
    }
}

#[derive(Serialize)]
struct UserDto {
    email: String,
    role: &'static str,
    created_at: i64,
    is_self: bool,
}

#[derive(Serialize)]
struct PasskeyDto {
    id: i64,
    name: String,
    created_at: i64,
    last_used_at: Option<i64>,
    /// Password manager or security key model, when its AAGUID is known.
    provider: Option<&'static str>,
    kind: PasskeyKind,
    created_device: Option<String>,
    last_used_device: Option<String>,
}

#[derive(Deserialize)]
struct SetupStartBody {
    setup_token: String,
    owner_email: String,
    smtp_host: String,
    smtp_port: u16,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Deserialize)]
struct SetupVerifyBody {
    code: String,
}

#[derive(Deserialize)]
struct OtpRequestBody {
    email: String,
}

#[derive(Deserialize)]
struct OtpVerifyBody {
    email: String,
    code: String,
}

#[derive(Debug, Default, Deserialize)]
struct DashboardFilterQuery {
    project: Option<String>,
    env: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize)]
struct AddUserBody {
    email: String,
    role: String,
}

#[derive(Deserialize)]
struct UpdateRoleBody {
    email: String,
    role: String,
}

#[derive(Deserialize)]
struct DeleteUserBody {
    email: String,
}

#[derive(Deserialize)]
struct SmtpSettingsBody {
    smtp_host: String,
    smtp_port: u16,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Deserialize)]
struct RenamePasskeyBody {
    name: String,
}

// --- Session & setup state --------------------------------------------------

async fn state_get<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if is_setup_mode(&app) {
        let pending = app.admin.as_ref().and_then(|st| {
            let guard = st.setup.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending.as_ref().map(|p| {
                (
                    p.owner_email.clone(),
                    p.smtp.host.clone(),
                    p.smtp.port,
                    p.smtp.from.clone(),
                    p.smtp.username.clone().unwrap_or_default(),
                    p.smtp.tls,
                )
            })
        });
        let cfg = app.config();
        let yaml_smtp = cfg.admin.as_ref().and_then(|a| a.smtp.as_ref());
        let yaml_email = cfg
            .admin
            .as_ref()
            .and_then(|a| a.emails.first())
            .cloned()
            .unwrap_or_default();

        let (pending_email, defaults) = match pending {
            Some((email, host, port, from, username, tls)) => (
                Some(email.clone()),
                SetupDefaultsDto {
                    owner_email: email,
                    smtp_host: host,
                    smtp_port: port,
                    smtp_from: from,
                    smtp_username: username,
                    smtp_tls: smtp_tls_str(tls),
                },
            ),
            None => (
                None,
                SetupDefaultsDto {
                    owner_email: yaml_email,
                    smtp_host: yaml_smtp.map(|s| s.host.clone()).unwrap_or_default(),
                    smtp_port: yaml_smtp.map(|s| s.port).unwrap_or(587),
                    smtp_from: yaml_smtp.map(|s| s.from.clone()).unwrap_or_default(),
                    smtp_username: yaml_smtp
                        .and_then(|s| s.username.clone())
                        .unwrap_or_default(),
                    smtp_tls: smtp_tls_str(yaml_smtp.map(|s| s.tls).unwrap_or(SmtpTls::Starttls)),
                },
            ),
        };

        return json_ok(json!({
            "setup_mode": true,
            "pending_setup_email": pending_email,
            "setup_defaults": defaults,
            "user": serde_json::Value::Null,
        }));
    }

    match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(auth) => json_ok(json!({
            "setup_mode": false,
            "user": SessionUserDto {
                email: auth.session.email,
                role: role_str(auth.role),
                csrf_token: auth.session.csrf_token,
            },
        })),
        SessionAuth::Unauthenticated | SessionAuth::Forbidden => json_ok(json!({
            "setup_mode": false,
            "user": serde_json::Value::Null,
        })),
    }
}

// --- Setup mode -------------------------------------------------------------

async fn setup_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(body): Json<SetupStartBody>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    if !admin_state.is_setup_mode() {
        return json_error(StatusCode::CONFLICT, "initial setup is already complete");
    }
    if let Err(retry) = app
        .rate_limiter
        .check("setup:start", app.rate_limits.setup_start)
    {
        tracing::warn!("setup start rate limit exceeded");
        return too_many_requests_json(retry);
    }

    let token_ok = {
        let guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .token
            .as_deref()
            .is_some_and(|expected| constant_time_eq(body.setup_token.trim(), expected))
    };
    if !token_ok {
        tracing::warn!("setup start rejected: invalid setup token");
        return json_error(StatusCode::FORBIDDEN, "Invalid setup token.");
    }

    let owner_email = normalize_email(&body.owner_email);
    if !deployer_config::is_valid_email(&owner_email) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Enter a valid owner email address.",
        );
    }

    if body.smtp_port == 0 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "SMTP port must be between 1 and 65535.",
        );
    }
    let tls = match parse_smtp_tls(&body.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let username = non_empty_trimmed(&body.smtp_username);
    let password = if body.smtp_password.is_empty() {
        None
    } else {
        Some(body.smtp_password)
    };
    let smtp = SmtpSettings {
        host: body.smtp_host.trim().to_owned(),
        port: body.smtp_port,
        from: body.smtp_from.trim().to_owned(),
        username,
        password,
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return json_error(StatusCode::BAD_REQUEST, &msg);
    }

    let code = generate_otp_code();
    let salt = random_hex(16);
    let code_hash = hash_otp(&salt, &owner_email, &code);
    if let Err(e) = app
        .mailer
        .send_otp(&smtp, &owner_email, &code, OTP_TTL_SECS / 60)
        .await
    {
        tracing::warn!(error = %e, email = %owner_email, "setup SMTP test delivery failed");
        return json_error(
            StatusCode::BAD_GATEWAY,
            &format!("SMTP delivery failed: {e}"),
        );
    }

    let now_secs = now();
    {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if guard.token.is_none() {
            return json_error(StatusCode::CONFLICT, "initial setup is already complete");
        }
        guard.pending = Some(PendingSetup {
            owner_email: owner_email.clone(),
            smtp,
            code_salt: salt,
            code_hash,
            attempts: 0,
            expires_at: now_secs.saturating_add(OTP_TTL_SECS),
        });
    }

    tracing::info!(email = %owner_email, "setup verification OTP sent");
    json_ok(json!({
        "ok": true,
        "pending_email": owner_email,
    }))
}

async fn setup_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(body): Json<SetupVerifyBody>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    if !admin_state.is_setup_mode() {
        return json_error(StatusCode::CONFLICT, "initial setup is already complete");
    }
    if let Err(retry) = app
        .rate_limiter
        .check("setup:verify", app.rate_limits.setup_verify)
    {
        tracing::warn!("setup verify rate limit exceeded");
        return too_many_requests_json(retry);
    }

    let code = body.code.trim();
    let invalid = "Invalid or expired verification code.";
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return json_error(StatusCode::BAD_REQUEST, invalid);
    }

    let now_secs = now();
    let (owner_email, smtp) = {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pending) = guard.pending.as_mut() else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Complete step 1 to send a verification code first.",
            );
        };
        if now_secs >= pending.expires_at || pending.attempts >= MAX_OTP_ATTEMPTS {
            guard.pending = None;
            return json_error(StatusCode::BAD_REQUEST, invalid);
        }
        let candidate = hash_otp(&pending.code_salt, &pending.owner_email, code);
        if !constant_time_eq(&candidate, &pending.code_hash) {
            pending.attempts += 1;
            if pending.attempts >= MAX_OTP_ATTEMPTS {
                guard.pending = None;
            }
            return json_error(StatusCode::UNAUTHORIZED, invalid);
        }
        (pending.owner_email.clone(), pending.smtp.clone())
    };

    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let email_for_store = owner_email.clone();
    if let Err(e) = app
        .with_store(move |s| {
            s.complete_initial_setup(&email_for_store, &smtp_json, db_time(now_secs))
        })
        .await
    {
        tracing::error!(error = %e, "cannot persist initial setup");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        guard.token = None;
        guard.pending = None;
    }

    let cookie = match create_session_and_cookie(&app, &owner_email).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "cannot create owner session after setup");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    super::config_api::record_audit_event(
        &app,
        &owner_email,
        "owner",
        "setup.complete",
        "system",
        "initial_setup",
        json!({
            "smtp_host": smtp.host,
            "smtp_port": smtp.port,
            "smtp_from": smtp.from,
            "smtp_tls": smtp_tls_str(smtp.tls),
        }),
    )
    .await;

    tracing::info!(email = %owner_email, "initial setup completed; owner signed in");
    let mut res = json_ok(json!({
        "ok": true,
        "email": owner_email,
    }));
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    res
}

// --- Authentication ---------------------------------------------------------

async fn otp_request<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(body): Json<OtpRequestBody>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    if let Err(retry) = app
        .rate_limiter
        .check("otp:req:all", app.rate_limits.otp_request_global)
    {
        tracing::warn!("global OTP request rate limit exceeded");
        return too_many_requests_json(retry);
    }
    let normalized_email = normalize_email(&body.email);
    if !normalized_email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("otp:req:{normalized_email}"),
            app.rate_limits.otp_request_per_email,
        )
    {
        tracing::warn!(email = %normalized_email, "per-email OTP request rate limit exceeded");
        return too_many_requests_json(retry);
    }
    let generic_msg = "If that email is authorized, a 6-digit sign-in code has been sent.";
    let role = lookup_user_role(&app, &body.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &body.email, role) else {
        tracing::info!("admin OTP requested for unauthorized email");
        return json_ok(json!({
            "ok": true,
            "email": normalized_email,
            "message": generic_msg,
        }));
    };

    let smtp = match load_smtp_settings(&app).await {
        Ok(Some(smtp)) => smtp,
        Ok(None) => {
            tracing::error!("no SMTP settings configured for OTP delivery");
            return json_error(StatusCode::SERVICE_UNAVAILABLE, "SMTP is not configured.");
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot load SMTP settings");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to deliver sign-in email.",
            );
        }
    };

    let code = generate_otp_code();
    let salt = random_hex(16);
    let code_hash = hash_otp(&salt, &canonical_email, &code);
    let now_secs = now();
    let expires_at = now_secs.saturating_add(OTP_TTL_SECS);
    let email_for_store = canonical_email.clone();
    if let Err(e) = app
        .with_store(move |s| {
            s.create_admin_otp(
                &email_for_store,
                &salt,
                &code_hash,
                db_time(now_secs),
                db_time(expires_at),
            )
        })
        .await
    {
        tracing::error!(error = %e, "cannot store admin OTP");
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to send sign-in code right now.",
        );
    }

    if let Err(e) = app
        .mailer
        .send_otp(&smtp, &canonical_email, &code, OTP_TTL_SECS / 60)
        .await
    {
        tracing::error!(error = %e, email = %canonical_email, "cannot send admin OTP email");
        return json_error(StatusCode::BAD_GATEWAY, "Unable to deliver sign-in email.");
    }

    tracing::info!(email = %canonical_email, "admin OTP sent");
    json_ok(json!({
        "ok": true,
        "email": canonical_email,
        "message": generic_msg,
    }))
}

async fn otp_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(body): Json<OtpVerifyBody>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let normalized_email = normalize_email(&body.email);
    if !normalized_email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("otp:ver:{normalized_email}"),
            app.rate_limits.otp_verify_per_email,
        )
    {
        tracing::warn!(email = %normalized_email, "per-email OTP verify rate limit exceeded");
        return too_many_requests_json(retry);
    }
    let invalid = "Invalid or expired sign-in code.";
    let role = lookup_user_role(&app, &body.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &body.email, role) else {
        tracing::info!("admin OTP verify attempted for unauthorized email");
        return json_error(StatusCode::UNAUTHORIZED, invalid);
    };
    let code = body.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return json_error(StatusCode::UNAUTHORIZED, invalid);
    }

    let now_secs = now();
    let email_lookup = canonical_email.clone();
    let otp = match app
        .with_store(move |s| s.latest_active_admin_otp(&email_lookup, db_time(now_secs)))
        .await
    {
        Ok(Some(otp)) => otp,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, invalid),
        Err(e) => {
            tracing::error!(error = %e, "cannot query admin OTP");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    if otp.attempts >= MAX_OTP_ATTEMPTS {
        let otp_id = otp.id;
        let _ = app
            .with_store(move |s| s.consume_admin_otp(otp_id, db_time(now_secs)))
            .await;
        return json_error(StatusCode::UNAUTHORIZED, invalid);
    }

    let candidate_hash = hash_otp(&otp.code_salt, &canonical_email, code);
    if !constant_time_eq(&candidate_hash, &otp.code_hash) {
        let otp_id = otp.id;
        let _ = app
            .with_store(move |s| s.increment_admin_otp_attempts(otp_id))
            .await;
        return json_error(StatusCode::UNAUTHORIZED, invalid);
    }

    let otp_id = otp.id;
    let consumed = match app
        .with_store(move |s| s.consume_admin_otp(otp_id, db_time(now_secs)))
        .await
    {
        Ok(consumed) => consumed,
        Err(e) => {
            tracing::error!(error = %e, "cannot consume admin OTP");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    if !consumed {
        return json_error(StatusCode::UNAUTHORIZED, invalid);
    }

    let cookie = match create_session_and_cookie(&app, &canonical_email).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "cannot create admin session");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    tracing::info!(email = %canonical_email, method = "otp", "admin signed in");
    let mut res = json_ok(json!({
        "ok": true,
        "email": canonical_email,
    }));
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    res
}

async fn logout<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if let Some(raw_token) = extract_session_cookie(&headers) {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let lookup = token_hash.clone();
        if let Ok(Some(session)) = app.with_store(move |s| s.get_admin_session(&lookup)).await {
            if !check_csrf_header(&headers, &session.csrf_token) {
                return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
            }
            let _ = app
                .with_store(move |s| s.delete_admin_session(&token_hash))
                .await;
        }
    }
    let is_https = app
        .config()
        .admin
        .as_ref()
        .is_some_and(|a| a.public_url.starts_with("https://"));
    let mut res = json_ok(json!({ "ok": true }));
    if let Ok(val) = HeaderValue::from_str(&clear_session_cookie(is_https)) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    res
}

// --- Dashboard & Deploys ----------------------------------------------------

async fn dashboard_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<DashboardFilterQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };

    let cfg = app.config();
    let mut env_keys = Vec::new();
    let mut projects = Vec::new();
    let mut env_names_set = BTreeSet::new();
    for (project_name, project) in &cfg.projects {
        projects.push(project_name.to_string());
        for env_name in project.environments.keys() {
            env_names_set.insert(env_name.to_string());
            env_keys.push((project_name.to_string(), env_name.to_string()));
        }
    }
    let env_names: Vec<String> = env_names_set.into_iter().collect();

    let filter_project = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let filter_env = query
        .env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let filter_status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(Status::parse_opt);

    let email = auth.session.email.clone();
    let fp_store = filter_project.clone();
    let fe_store = filter_env.clone();

    let data = app
        .with_store(move |s| {
            let mut environments = Vec::with_capacity(env_keys.len());
            for (project, environment) in env_keys {
                let current = s.current(&project, &environment)?;
                environments.push((project, environment, current));
            }
            let deploys = s.filtered_deploys(
                &DeployFilter {
                    project: fp_store.as_deref(),
                    environment: fe_store.as_deref(),
                    status: filter_status,
                },
                DASHBOARD_DEPLOY_LIMIT,
            )?;
            let denials = s.recent_denials(DASHBOARD_DENIAL_LIMIT)?;
            let passkeys = s.list_admin_passkeys(&email)?;
            Ok((environments, deploys, denials, passkeys.len()))
        })
        .await;

    let (environments, deploys, denials, passkey_count) = match data {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "cannot load admin dashboard");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let env_dtos: Vec<EnvironmentDto> = environments
        .into_iter()
        .map(|(project, environment, current)| EnvironmentDto {
            project,
            environment,
            current: current.as_ref().map(DeployDto::from),
        })
        .collect();
    let deploy_dtos: Vec<DeployDto> = deploys.iter().map(DeployDto::from).collect();
    let denial_dtos: Vec<DenialDto> = denials.iter().map(DenialDto::from).collect();

    json_ok(json!({
        "environments": env_dtos,
        "deploys": deploy_dtos,
        "denials": denial_dtos,
        "passkey_count": passkey_count,
        "projects": projects,
        "env_names": env_names,
    }))
}

async fn deploy_detail_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };

    let deploy = match app.with_store(move |s| s.get(id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "deploy not found"),
        Err(e) => {
            tracing::error!(error = %e, deploy_id = id, "cannot load deploy detail");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let can_operate = matches!(auth.role, AdminRole::Owner | AdminRole::Admin);
    let can_cancel = can_operate && deploy.status == Status::Queued;
    let can_rollback = can_operate && deploy.status == Status::Succeeded && deploy.digest.is_some();

    json_ok(json!({
        "deploy": DeployDto::from(&deploy),
        "can_cancel": can_cancel,
        "can_rollback": can_rollback,
    }))
}

async fn deploy_cancel<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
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

    let deploy = match app.with_store(move |s| s.get(id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for cancel");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let now_secs = now();
    let expires_at = u64::try_from(auth.session.expires_at).unwrap_or(0);
    if let Err(denial) = authorize_admin(
        &app.config(),
        &auth.session.email,
        Some(auth.role),
        expires_at,
        AdminAction::CancelQueuedDeploy {
            project: &deploy.project,
            environment: &deploy.environment,
        },
        now_secs,
    ) {
        tracing::warn!(email = %auth.session.email, deploy = id, reason = %denial, "admin cancel denied");
        return match denial {
            AdminDenial::InsufficientRole { .. } => {
                json_error(StatusCode::FORBIDDEN, "insufficient role")
            }
            _ => json_error(StatusCode::FORBIDDEN, "Action not permitted."),
        };
    }

    let reason = format!("canceled by {}", auth.session.email);
    match app
        .with_store(move |s| s.cancel_queued(id, &reason, db_time(now_secs)))
        .await
    {
        Ok(true) => {
            super::config_api::record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "deploy.cancel",
                "deploy",
                &id.to_string(),
                json!({
                    "project": deploy.project,
                    "environment": deploy.environment,
                    "version": deploy.version,
                }),
            )
            .await;
            tracing::info!(deploy = id, email = %auth.session.email, "admin canceled queued deploy");
            json_ok(json!({
                "ok": true,
                "message": format!("Deploy #{id} canceled."),
            }))
        }
        Ok(false) => json_error(
            StatusCode::CONFLICT,
            &format!("Deploy #{id} is no longer queued and cannot be canceled."),
        ),
        Err(e) => {
            tracing::error!(error = %e, deploy = id, "cannot cancel deploy");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn deploy_rollback<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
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

    let source = match app.with_store(move |s| s.get(source_id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Source deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for rollback");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    if source.status != Status::Succeeded {
        return json_error(
            StatusCode::CONFLICT,
            "Rollback is only allowed from a previously succeeded deploy.",
        );
    }
    let Some(digest_raw) = source.digest.as_deref() else {
        return json_error(
            StatusCode::CONFLICT,
            "Source deploy has no recorded digest.",
        );
    };
    let Ok(digest) = Digest::parse(digest_raw) else {
        return json_error(StatusCode::CONFLICT, "Source deploy digest is invalid.");
    };

    let now_secs = now();
    let expires_at = u64::try_from(auth.session.expires_at).unwrap_or(0);
    let grant = match authorize_admin(
        &app.config(),
        &auth.session.email,
        Some(auth.role),
        expires_at,
        AdminAction::Rollback {
            project: &source.project,
            environment: &source.environment,
        },
        now_secs,
    ) {
        Ok(grant) => grant,
        Err(denial) => {
            tracing::warn!(email = %auth.session.email, source_deploy = source_id, reason = %denial, "admin rollback denied");
            return match denial {
                AdminDenial::InsufficientRole { .. } => {
                    json_error(StatusCode::FORBIDDEN, "insufficient role")
                }
                _ => json_error(StatusCode::FORBIDDEN, "Action not permitted."),
            };
        }
    };

    let (Some(project_name), Some(env_name)) = (grant.project, grant.environment) else {
        return json_error(StatusCode::FORBIDDEN, "Action not permitted.");
    };
    let project = project_name.to_string();
    let environment = env_name.to_string();
    let version = source.version.clone();
    let digest_str = digest.to_string();
    let admin_email = grant.email;
    let audit_claims = json!({
        "admin_email": admin_email,
        "rollback_from_deploy_id": source_id,
    });

    let new_id = {
        let (project, environment, version, digest_str, admin_email) = (
            project.clone(),
            environment.clone(),
            version.clone(),
            digest_str.clone(),
            admin_email.clone(),
        );
        match app
            .with_store(move |s| {
                let id = s.create_deploy(&NewDeploy {
                    project: &project,
                    environment: &environment,
                    version: &version,
                    issuer: "admin",
                    subject: Some(&admin_email),
                    claims: &audit_claims,
                    requested_at: db_time(now_secs),
                })?;
                s.set_digest(id, &digest_str)?;
                Ok(id)
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create rollback deploy");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
            }
        }
    };

    super::config_api::record_audit_event(
        &app,
        &admin_email,
        auth.role.as_str(),
        "deploy.rollback",
        "deploy",
        &new_id.to_string(),
        json!({
            "source_deploy_id": source_id,
            "project": project,
            "environment": environment,
            "version": version,
            "digest": digest_str,
        }),
    )
    .await;

    tracing::info!(
        deploy = new_id,
        rollback_from = source_id,
        %project,
        %environment,
        %version,
        %digest,
        email = %admin_email,
        "admin rollback accepted"
    );

    tokio::spawn(pipeline::run(
        Arc::clone(&app),
        Accepted {
            id: new_id,
            project,
            environment,
            version,
            actor: admin_email,
            trigger: crate::TriggerContext {
                kind: "rollback".into(),
                ..Default::default()
            },
            pinned_digest: Some(digest),
            github_deployment_id: None,
        },
    ));

    let mut res = json_ok(json!({
        "ok": true,
        "deploy_id": new_id,
        "message": format!("Rollback queued as deploy #{new_id} (from #{source_id})."),
    }));
    if let Ok(val) = HeaderValue::from_str(&format!("/deploys/{new_id}/")) {
        res.headers_mut().insert(LOCATION, val);
    }
    res
}

#[derive(Deserialize)]
struct DispatchDeployBody {
    project: String,
    environment: String,
    version: String,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    sha: Option<String>,
}

async fn deploy_dispatch<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<DispatchDeployBody>,
) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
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

    let project_in = body.project.trim();
    let env_in = body.environment.trim();
    let version_in = body.version.trim();
    if project_in.is_empty() || env_in.is_empty() || version_in.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Project, environment, and version are required.",
        );
    }

    let now_secs = now();
    let expires_at = u64::try_from(auth.session.expires_at).unwrap_or(0);
    let grant = match authorize_admin(
        &app.config(),
        &auth.session.email,
        Some(auth.role),
        expires_at,
        AdminAction::TriggerDeploy {
            project: project_in,
            environment: env_in,
            version: version_in,
        },
        now_secs,
    ) {
        Ok(g) => g,
        Err(denial) => {
            tracing::warn!(email = %auth.session.email, reason = %denial, "manual deploy dispatch denied");
            return match denial {
                AdminDenial::InsufficientRole { .. } => {
                    json_error(StatusCode::FORBIDDEN, "insufficient role")
                }
                AdminDenial::InvalidVersion(_) => {
                    json_error(StatusCode::BAD_REQUEST, &denial.to_string())
                }
                AdminDenial::ManualDispatchDisabled(_) => json_error(
                    StatusCode::FORBIDDEN,
                    "This deploy has no manual trigger; add one to dispatch it by hand.",
                ),
                AdminDenial::UnknownProject(_) | AdminDenial::UnknownEnvironment(_) => {
                    json_error(StatusCode::NOT_FOUND, &denial.to_string())
                }
                _ => json_error(StatusCode::FORBIDDEN, "Action not permitted."),
            };
        }
    };

    let (Some(project_name), Some(env_name)) = (grant.project, grant.environment) else {
        return json_error(StatusCode::FORBIDDEN, "Action not permitted.");
    };
    let project = project_name.to_string();
    let environment = env_name.to_string();
    let version = version_in.to_owned();
    let admin_email = grant.email;
    let trigger = crate::TriggerContext {
        kind: "manual".into(),
        tag: crate::TriggerContext::clean(body.tag.as_deref()),
        branch: crate::TriggerContext::clean(body.branch.as_deref()),
        sha: crate::TriggerContext::clean(body.sha.as_deref()),
        repo: None,
    };
    let audit_claims = json!({
        "admin_email": admin_email,
        "trigger": trigger.to_json(),
    });

    let new_id = {
        let (p, e, v, a) = (
            project.clone(),
            environment.clone(),
            version.clone(),
            admin_email.clone(),
        );
        match app
            .with_store(move |s| {
                s.create_deploy(&NewDeploy {
                    project: &p,
                    environment: &e,
                    version: &v,
                    issuer: "admin",
                    subject: Some(&a),
                    claims: &audit_claims,
                    requested_at: db_time(now_secs),
                })
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create manually dispatched deploy");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
            }
        }
    };

    super::config_api::record_audit_event(
        &app,
        &admin_email,
        auth.role.as_str(),
        "deploy.dispatch",
        "deploy",
        &new_id.to_string(),
        json!({
            "project": project,
            "environment": environment,
            "version": version,
            "tag": trigger.tag,
            "branch": trigger.branch,
            "sha": trigger.sha,
        }),
    )
    .await;

    tokio::spawn(pipeline::run(
        Arc::clone(&app),
        Accepted {
            id: new_id,
            project: project.clone(),
            environment: environment.clone(),
            version: version.clone(),
            actor: admin_email,
            trigger,
            pinned_digest: None,
            github_deployment_id: None,
        },
    ));

    let mut res = json_ok(json!({
        "ok": true,
        "deploy_id": new_id,
        "message": format!("Dispatched deploy #{new_id} ({project}/{environment} @ {version})."),
    }));
    if let Ok(val) = HeaderValue::from_str(&format!("/deploys/{new_id}/")) {
        res.headers_mut().insert(LOCATION, val);
    }
    res
}

// --- Users (owner & admin) --------------------------------------------------

async fn users_get<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "insufficient role"),
    };

    let users: Vec<AdminUser> = match app.with_store(|s| s.list_admin_users()).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list admin users");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let dtos: Vec<UserDto> = users
        .into_iter()
        .map(|u| {
            let is_self = u.email == auth.session.email;
            UserDto {
                email: u.email,
                role: role_str(u.role),
                created_at: u.created_at,
                is_self,
            }
        })
        .collect();

    json_ok(json!({ "users": dtos }))
}

async fn users_add<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<AddUserBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "insufficient role"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let email = normalize_email(&body.email);
    if !deployer_config::is_valid_email(&email) {
        return json_error(StatusCode::BAD_REQUEST, "Enter a valid email address.");
    }
    let Some(target_role) = AdminRole::parse(&body.role) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid role.");
    };
    if target_role == AdminRole::Owner && auth.role != AdminRole::Owner {
        return json_error(StatusCode::FORBIDDEN, "only owners can assign owner role");
    }

    let now_secs = now();
    let email_store = email.clone();
    let actor_email = auth.session.email.clone();
    match app
        .with_store(move |s| {
            s.upsert_admin_user(
                &email_store,
                target_role,
                Some(&actor_email),
                db_time(now_secs),
            )
        })
        .await
    {
        Ok(()) => {
            super::config_api::record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "user.upsert",
                "user",
                &email,
                json!({ "role": target_role.as_str() }),
            )
            .await;
            tracing::info!(actor = %auth.session.email, user = %email, role = target_role.as_str(), "admin user upserted");
            json_ok(json!({
                "ok": true,
                "message": format!("Saved {email} as {}.", target_role.as_str()),
            }))
        }
        Err(StoreError::LastOwner) => json_error(
            StatusCode::CONFLICT,
            "Cannot demote the last remaining owner.",
        ),
        Err(e) => {
            tracing::error!(error = %e, "cannot save admin user");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn users_role<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<UpdateRoleBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "insufficient role"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let email = normalize_email(&body.email);
    let Some(target_role) = AdminRole::parse(&body.role) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid role.");
    };
    if target_role == AdminRole::Owner && auth.role != AdminRole::Owner {
        return json_error(StatusCode::FORBIDDEN, "only owners can assign owner role");
    }
    let existing_role = lookup_user_role(&app, &email).await;
    if existing_role == Some(AdminRole::Owner) && auth.role != AdminRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "only owners can modify owner accounts",
        );
    }

    let email_store = email.clone();
    match app
        .with_store(move |s| s.set_admin_user_role(&email_store, target_role))
        .await
    {
        Ok(()) => {
            super::config_api::record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "user.role",
                "user",
                &email,
                json!({
                    "previous_role": existing_role.map(role_str),
                    "new_role": target_role.as_str(),
                }),
            )
            .await;
            tracing::info!(actor = %auth.session.email, user = %email, role = target_role.as_str(), "admin user role updated");
            json_ok(json!({
                "ok": true,
                "message": format!("Updated {email} to {}.", target_role.as_str()),
            }))
        }
        Err(StoreError::LastOwner) => json_error(
            StatusCode::CONFLICT,
            "Cannot demote the last remaining owner.",
        ),
        Err(StoreError::UserNotFound(_)) => json_error(StatusCode::NOT_FOUND, "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot update admin user role");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn users_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<DeleteUserBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "insufficient role"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let email = normalize_email(&body.email);
    let existing_role = lookup_user_role(&app, &email).await;
    if existing_role == Some(AdminRole::Owner) && auth.role != AdminRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "only owners can remove owner accounts",
        );
    }

    let email_store = email.clone();
    match app
        .with_store(move |s| s.delete_admin_user(&email_store))
        .await
    {
        Ok(()) => {
            super::config_api::record_audit_event(
                &app,
                &auth.session.email,
                auth.role.as_str(),
                "user.delete",
                "user",
                &email,
                json!({ "previous_role": existing_role.map(role_str) }),
            )
            .await;
            tracing::info!(actor = %auth.session.email, user = %email, "admin user deleted");
            json_ok(json!({
                "ok": true,
                "message": format!("Removed {email}."),
            }))
        }
        Err(StoreError::LastOwner) => json_error(
            StatusCode::CONFLICT,
            "Cannot remove the last remaining owner.",
        ),
        Err(StoreError::UserNotFound(_)) => json_error(StatusCode::NOT_FOUND, "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete admin user");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

// --- Settings (owner only) --------------------------------------------------

async fn settings_get<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let _auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "owner role required"),
    };

    let smtp = match load_smtp_settings(&app).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot load SMTP settings");
            None
        }
    };

    let smtp_json = smtp.map(|s| {
        json!({
            "host": s.host,
            "port": s.port,
            "from": s.from,
            "username": s.username.unwrap_or_default(),
            "tls": smtp_tls_str(s.tls),
            "has_password": s.password.is_some(),
        })
    });

    json_ok(json!({ "smtp": smtp_json }))
}

async fn settings_smtp_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(body): Json<SmtpSettingsBody>,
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

    if body.smtp_port == 0 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "SMTP port must be between 1 and 65535.",
        );
    }
    let tls = match parse_smtp_tls(&body.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let username = non_empty_trimmed(&body.smtp_username);
    let password_updated = !body.smtp_password.is_empty();
    let password = if password_updated {
        Some(body.smtp_password)
    } else if username.is_some() {
        load_smtp_settings(&app)
            .await
            .ok()
            .flatten()
            .and_then(|existing| existing.password)
    } else {
        None
    };

    let smtp = SmtpSettings {
        host: body.smtp_host.trim().to_owned(),
        port: body.smtp_port,
        from: body.smtp_from.trim().to_owned(),
        username,
        password,
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return json_error(StatusCode::BAD_REQUEST, &msg);
    }

    let audit_details = json!({
        "host": smtp.host,
        "port": smtp.port,
        "from": smtp.from,
        "tls": smtp_tls_str(smtp.tls),
        "has_username": smtp.username.is_some(),
        "password_updated": password_updated,
    });
    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };
    let now_secs = now();
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("smtp", &smtp_json, db_time(now_secs)))
        .await
    {
        tracing::error!(error = %e, "cannot save SMTP settings");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
    }

    super::config_api::record_audit_event(
        &app,
        &auth.session.email,
        auth.role.as_str(),
        "smtp.update",
        "integration",
        "smtp",
        audit_details,
    )
    .await;

    tracing::info!(actor = %auth.session.email, "SMTP settings updated");
    json_ok(json!({
        "ok": true,
        "message": "SMTP settings saved.",
    }))
}

// --- Passkeys (self) --------------------------------------------------------

async fn passkeys_get<B: Backends>(State(app): State<Arc<App<B>>>, headers: HeaderMap) -> Response {
    if is_setup_mode(&app) {
        return json_error(StatusCode::CONFLICT, "setup required");
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };

    let email = auth.session.email.clone();
    let passkeys = match app.with_store(move |s| s.list_admin_passkeys(&email)).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list passkeys");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.");
        }
    };

    let dtos: Vec<PasskeyDto> = passkeys
        .into_iter()
        .map(|p| PasskeyDto {
            id: p.id,
            provider: p.aaguid.as_deref().and_then(provider_name),
            kind: passkey_kind(&p.passkey_json),
            name: p.name,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
            created_device: p.created_device,
            last_used_device: p.last_used_device,
        })
        .collect();

    json_ok(json!({ "passkeys": dtos }))
}

async fn passkey_rename<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<RenamePasskeyBody>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let name = match validate_passkey_name(&body.name) {
        Ok(n) => n,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.rename_admin_passkey(id, &email, &name))
        .await
    {
        Ok(true) => json_ok(json!({ "ok": true, "message": "Passkey renamed." })),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot rename passkey");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}

async fn passkey_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        SessionAuth::Forbidden => return json_error(StatusCode::FORBIDDEN, "forbidden"),
    };
    if !check_csrf_header(&headers, &auth.session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.delete_admin_passkey(id, &email))
        .await
    {
        Ok(true) => {
            tracing::info!(email = %auth.session.email, passkey_id = id, "admin passkey deleted");
            json_ok(json!({ "ok": true, "message": "Passkey deleted." }))
        }
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete passkey");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
        }
    }
}
