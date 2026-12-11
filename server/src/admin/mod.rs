//! Embedded admin panel mounted at `/` when `admin:` is configured.
//!
//! When SQLite has no `owner` user yet, the panel starts in interactive setup
//! mode (`/setup`), guarded by a one-time setup token printed in the terminal.
//! Once an owner and SMTP relay are verified via email OTP, normal login
//! supports email OTP and WebAuthn passkeys with three roles (`owner`, `admin`,
//! `member`). Every authorization decision goes through `deployer-policy`.

mod api;
mod config_api;
mod passkey_info;
mod spa;
mod ui;

pub(crate) use config_api::{lookup_custom_webhook_secret, ui_channels_from_setting};

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deployer_artifact::Digest;
use deployer_config::{AdminConfig, AdminRole, SmtpTls, is_valid_email};
use deployer_policy::{
    AdminAction, AdminDenial, authorize_admin, authorize_admin_login, normalize_email,
};
use deployer_store::{AdminSession, DeployFilter, NewDeploy, Status, StoreError};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, DiscoverableKey, Passkey,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Webauthn, WebauthnBuilder,
};

use crate::admin::ui::{EnvironmentSummary, SetupView};
use crate::mailer::{Mailer, SmtpSettings};
use crate::pipeline::{self, Accepted};
use crate::{App, Backends, db_time, now};

const SESSION_COOKIE_NAME: &str = "deployer_session";
const OTP_TTL_SECS: u64 = 600;
const MAX_OTP_ATTEMPTS: i64 = 5;
const CHALLENGE_TTL_SECS: u64 = 300;
const MAX_PENDING_CHALLENGES: usize = 256;
/// Sign-ins without an email are open to anyone, so they may hold at most this
/// many of the pending ceremonies and never crowd out the others.
const MAX_PENDING_DISCOVERABLE: usize = MAX_PENDING_CHALLENGES / 2;
const DASHBOARD_DEPLOY_LIMIT: u32 = 50;
const DASHBOARD_DENIAL_LIMIT: u32 = 30;
const MAX_PASSKEY_NAME_LEN: usize = 64;

/// `img-src 'self'` only allows same-origin images: the favicon under `/assets/`.
const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                          img-src 'self'; connect-src 'self'; form-action 'self' https://github.com; \
                          frame-ancestors 'none'; base-uri 'none'";

/// Runtime state for the admin panel (only constructed when `config.admin` is `Some`).
pub(crate) struct AdminState {
    webauthn: Webauthn,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    setup: Mutex<SetupState>,
}

struct SetupState {
    /// Non-`None` while the server is in first-boot setup mode (no `owner` in SQLite).
    token: Option<String>,
    /// Pending SMTP + owner email waiting for 6-digit OTP verification.
    pending: Option<PendingSetup>,
}

struct PendingSetup {
    owner_email: String,
    smtp: SmtpSettings,
    code_salt: String,
    code_hash: String,
    attempts: i64,
    expires_at: u64,
}

enum PendingCeremony {
    Register {
        email: String,
        user_uuid: Uuid,
        state: PasskeyRegistration,
    },
    Authenticate {
        email: String,
        state: PasskeyAuthentication,
    },
    /// Passkey sign-in without an email: the credential names the user.
    Discoverable { state: DiscoverableAuthentication },
}

struct PendingChallenge {
    expires_at: u64,
    ceremony: PendingCeremony,
}

/// User name and display name stored in a new passkey: `DeployMatic:<email>`.
pub(crate) fn passkey_user_label(email: &str) -> String {
    format!("DeployMatic:{email}")
}

impl AdminState {
    pub(crate) fn new(admin: &AdminConfig, has_owner: bool) -> Result<Self, String> {
        let origin =
            Url::parse(&admin.public_url).map_err(|e| format!("invalid admin.public_url: {e}"))?;
        let webauthn = WebauthnBuilder::new(admin.rp_id(), &origin)
            .map_err(|e| format!("cannot configure WebAuthn: {e}"))?
            .rp_name("DeployMatic")
            .build()
            .map_err(|e| format!("cannot build WebAuthn engine: {e}"))?;
        let token = if has_owner {
            None
        } else {
            Some(random_token_b64url(24))
        };
        Ok(Self {
            webauthn,
            challenges: Mutex::new(HashMap::new()),
            setup: Mutex::new(SetupState {
                token,
                pending: None,
            }),
        })
    }

    pub(crate) fn setup_token(&self) -> Option<String> {
        self.setup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .token
            .clone()
    }

    pub(crate) fn is_setup_mode(&self) -> bool {
        self.setup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .token
            .is_some()
    }

    fn insert_challenge(
        &self,
        ceremony: PendingCeremony,
        now: u64,
    ) -> Result<String, &'static str> {
        let mut map = self.challenges.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err("too many pending authentication ceremonies; try again shortly");
        }
        if matches!(ceremony, PendingCeremony::Discoverable { .. })
            && map
                .values()
                .filter(|c| matches!(c.ceremony, PendingCeremony::Discoverable { .. }))
                .count()
                >= MAX_PENDING_DISCOVERABLE
        {
            return Err("too many pending passkey sign-ins; try again shortly");
        }
        let id = random_token_b64url(24);
        map.insert(
            id.clone(),
            PendingChallenge {
                expires_at: now.saturating_add(CHALLENGE_TTL_SECS),
                ceremony,
            },
        );
        Ok(id)
    }

    fn take_challenge(&self, id: &str, now: u64) -> Option<PendingCeremony> {
        let mut map = self.challenges.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.expires_at > now);
        map.remove(id)
            .filter(|c| c.expires_at > now)
            .map(|c| c.ceremony)
    }
}

/// Mounts the admin panel routes at `/`.
pub(crate) fn router<B: Backends>() -> Router<Arc<App<B>>> {
    let base = Router::new()
        .route("/assets/{*path}", get(spa::asset))
        .route("/setup/start", post(setup_start::<B>))
        .route("/setup/verify", post(setup_verify::<B>))
        .route("/auth/otp/request", post(otp_request::<B>))
        .route("/auth/otp/verify", post(otp_verify::<B>))
        .route("/auth/passkey/start", post(passkey_login_start::<B>))
        .route("/auth/passkey/finish", post(passkey_login_finish::<B>))
        .route("/auth/logout", post(logout::<B>))
        .route(
            "/passkeys/register/start",
            post(passkey_register_start::<B>),
        )
        .route(
            "/passkeys/register/finish",
            post(passkey_register_finish::<B>),
        )
        .route("/passkeys/{id}/rename", post(passkey_rename::<B>))
        .route("/passkeys/{id}/delete", post(passkey_delete::<B>))
        .route("/deploys/{id}/cancel", post(cancel_deploy::<B>))
        .route("/deploys/{id}/rollback", post(rollback_deploy::<B>))
        .route("/users/add", post(users_add::<B>))
        .route("/users/role", post(users_role::<B>))
        .route("/users/delete", post(users_delete::<B>))
        .route("/settings/smtp", post(settings_smtp_post::<B>))
        .merge(api::router::<B>())
        .merge(config_api::router::<B>());

    if spa::HAS_SPA {
        // SPA pages use canonical trailing-slash URLs (`/targets/`, `/deploys/7/`),
        // which map cleanly onto static hosting rewrites. The slash-less form
        // permanently redirects to the canonical one, query string included.
        let mut router = base.route("/", get(spa::index));
        for page in SPA_PAGES {
            router = router
                .route(page, get(spa::redirect_to_slash))
                .route(&format!("{page}/"), get(spa::index));
        }
        router
    } else {
        base.route("/assets/admin.css", get(asset_css))
            .route("/assets/admin.js", get(asset_js))
            .route("/", get(dashboard::<B>))
            .route("/setup", get(setup_get::<B>))
            .route("/login", get(login_get::<B>))
            .route("/passkeys", get(passkeys_get::<B>))
            .route("/deploys/{id}", get(deploy_detail::<B>))
            .route("/users", get(users_get::<B>))
            .route("/settings", get(settings_get::<B>))
            .route("/styleguide", get(styleguide_get::<B>))
    }
}

/// SPA page routes, without their canonical trailing slash.
const SPA_PAGES: &[&str] = &[
    "/setup",
    "/login",
    "/passkeys",
    "/deploys",
    "/deploys/{id}",
    "/users",
    "/settings",
    "/keys",
    // Old address of the Keys page, kept so bookmarks still open it.
    "/targets",
    "/integrations",
    "/projects",
    "/audit",
    "/admin",
    "/account",
    "/styleguide",
];

// --- Security headers & response helpers -----------------------------------

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_HEADER),
    );
    response
}

fn html_response(body: String) -> Response {
    with_security_headers(Html(body).into_response())
}

fn json_error(status: StatusCode, message: &str) -> Response {
    with_security_headers((status, Json(json!({ "error": message }))).into_response())
}

fn forbidden_response(message: &str) -> Response {
    with_security_headers((StatusCode::FORBIDDEN, message.to_owned()).into_response())
}

fn too_many_requests_response(retry_after: std::time::Duration) -> Response {
    let secs = crate::ratelimit::retry_after_secs(retry_after);
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        format!("Too many requests. Try again in {secs} seconds."),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        res.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    with_security_headers(res)
}

fn too_many_requests_json(retry_after: std::time::Duration) -> Response {
    let secs = crate::ratelimit::retry_after_secs(retry_after);
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "error": "too many requests", "retry_after_secs": secs })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        res.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    with_security_headers(res)
}

fn redirect_with_query(path: &str, key: &str, value: &str) -> Response {
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    with_security_headers(Redirect::to(&format!("{path}?{encoded}")).into_response())
}

fn redirect_login_with_email(email: &str, key: &str, value: &str) -> Response {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if !email.is_empty() {
        ser.append_pair("email", email);
    }
    ser.append_pair(key, value);
    let encoded = ser.finish();
    with_security_headers(Redirect::to(&format!("/login?{encoded}")).into_response())
}

async fn asset_css() -> Response {
    let mut res = ([(CONTENT_TYPE, "text/css; charset=utf-8")], ui::ADMIN_CSS).into_response();
    res.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    res
}

async fn asset_js() -> Response {
    let mut res = (
        [(CONTENT_TYPE, "application/javascript; charset=utf-8")],
        ui::ADMIN_JS,
    )
        .into_response();
    res.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    res
}

// --- Crypto, cookie, SMTP & session helpers --------------------------------

fn random_token_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill(&mut buf[..]);
    hex::encode(buf)
}

fn generate_otp_code() -> String {
    let n: u32 = rand::rng().random_range(0..1_000_000);
    format!("{n:06}")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hash_otp(salt: &str, email: &str, code: &str) -> String {
    sha256_hex(format!("{salt}:{email}:{code}").as_bytes())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn build_session_cookie(token: &str, ttl_secs: u64, is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={ttl_secs}{secure}"
    )
}

fn clear_session_cookie(is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
}

fn is_setup_mode<B: Backends>(app: &App<B>) -> bool {
    app.admin.as_ref().is_some_and(AdminState::is_setup_mode)
}

struct AuthSession {
    session: AdminSession,
    role: AdminRole,
}

enum SessionAuth {
    Ok(AuthSession),
    Unauthenticated,
    Forbidden,
}

async fn lookup_user_role<B: Backends>(app: &App<B>, email: &str) -> Option<AdminRole> {
    let normalized = normalize_email(email);
    if normalized.is_empty() {
        return None;
    }
    app.with_store(move |s| s.get_admin_user(&normalized))
        .await
        .ok()
        .flatten()
        .map(|u| u.role)
}

async fn load_session_for<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    action: AdminAction<'_>,
) -> SessionAuth {
    let Some(raw_token) = extract_session_cookie(headers) else {
        return SessionAuth::Unauthenticated;
    };
    let token_hash = sha256_hex(raw_token.as_bytes());
    let Ok(Some(session)) = app
        .with_store(move |s| s.get_admin_session(&token_hash))
        .await
    else {
        return SessionAuth::Unauthenticated;
    };
    let role = lookup_user_role(app, &session.email).await;
    let expires_at = u64::try_from(session.expires_at).unwrap_or(0);
    let config = app.config();
    match authorize_admin(&config, &session.email, role, expires_at, action, now()) {
        Ok(grant) => SessionAuth::Ok(AuthSession {
            session,
            role: grant.role,
        }),
        Err(AdminDenial::InsufficientRole { .. }) => SessionAuth::Forbidden,
        Err(_) => SessionAuth::Unauthenticated,
    }
}

async fn load_smtp_settings<B: Backends>(app: &App<B>) -> Result<Option<SmtpSettings>, String> {
    if let Some(raw) = app
        .with_store(|s| s.get_admin_setting("smtp"))
        .await
        .map_err(|e| e.to_string())?
    {
        let settings: SmtpSettings =
            serde_json::from_str(&raw).map_err(|e| format!("corrupt SMTP settings in DB: {e}"))?;
        return Ok(Some(settings));
    }
    let config = app.config();
    if let Some(cfg) = config.admin.as_ref().and_then(|a| a.smtp.as_ref()) {
        return Ok(Some(SmtpSettings::from_config(cfg)?));
    }
    Ok(None)
}

async fn create_session_and_cookie<B: Backends>(
    app: &App<B>,
    email: &str,
) -> Result<String, String> {
    let config = app.config();
    let admin_cfg = config
        .admin
        .as_ref()
        .ok_or_else(|| "admin panel is disabled".to_owned())?;
    let raw_token = random_token_b64url(32);
    let token_hash = sha256_hex(raw_token.as_bytes());
    let csrf_token = random_hex(32);
    let now_secs = now();
    let expires_at = now_secs.saturating_add(admin_cfg.session_ttl_secs);
    let session = AdminSession {
        token_hash,
        email: email.to_owned(),
        csrf_token,
        created_at: db_time(now_secs),
        expires_at: db_time(expires_at),
    };
    app.with_store(move |s| s.create_admin_session(&session))
        .await
        .map_err(|e| e.to_string())?;
    Ok(build_session_cookie(
        &raw_token,
        admin_cfg.session_ttl_secs,
        admin_cfg.is_https(),
    ))
}

/// "Browser on OS" for the request's User-Agent, if recognisable.
fn request_device(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .and_then(passkey_info::describe_user_agent)
}

fn validate_passkey_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PASSKEY_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err("passkey name must be 1..64 printable characters");
    }
    Ok(trimmed.to_owned())
}

fn parse_smtp_tls(raw: &str) -> Result<SmtpTls, &'static str> {
    match raw.trim() {
        "starttls" => Ok(SmtpTls::Starttls),
        "tls" => Ok(SmtpTls::Tls),
        "none" => Ok(SmtpTls::None),
        _ => Err("Invalid SMTP TLS mode."),
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

// --- Query & form types ----------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct FlashQuery {
    msg: Option<String>,
    err: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetupStartForm {
    setup_token: String,
    owner_email: String,
    smtp_host: String,
    smtp_port: String,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Debug, Deserialize)]
struct SetupVerifyForm {
    code: String,
}

#[derive(Debug, Deserialize)]
struct OtpRequestForm {
    email: String,
}

#[derive(Debug, Deserialize)]
struct OtpVerifyForm {
    email: String,
    code: String,
}

#[derive(Debug, Deserialize)]
struct CsrfForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct RenamePasskeyForm {
    csrf_token: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct UserRoleForm {
    csrf_token: String,
    email: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct UserDeleteForm {
    csrf_token: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct SmtpSettingsForm {
    csrf_token: String,
    smtp_host: String,
    smtp_port: String,
    smtp_from: String,
    smtp_tls: String,
    #[serde(default)]
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
}

#[derive(Debug, Deserialize)]
struct PasskeyStartRequest {
    email: String,
}

#[derive(Debug, Serialize)]
struct PasskeyAuthStartResponse {
    challenge_id: String,
    options: RequestChallengeResponse,
}

#[derive(Debug, Deserialize)]
struct PasskeyAuthFinishRequest {
    challenge_id: String,
    credential: PublicKeyCredential,
}

#[derive(Debug, Serialize)]
struct PasskeyRegisterStartResponse {
    challenge_id: String,
    options: serde_json::Value,
}

/// Registration options asking for a discoverable ("resident") passkey, so the
/// account can sign in later without typing its email. `preferred` still lets
/// a security key without free slots register a non-resident one; the server
/// does not require either kind.
fn prefer_resident_key(options: &CreationChallengeResponse) -> serde_json::Value {
    let mut value = serde_json::to_value(options).unwrap_or(serde_json::Value::Null);
    if let Some(public_key) = value.get_mut("publicKey").and_then(|v| v.as_object_mut()) {
        let selection = public_key
            .entry("authenticatorSelection")
            .or_insert_with(|| json!({}));
        if let Some(sel) = selection.as_object_mut() {
            sel.insert("residentKey".to_owned(), json!("preferred"));
        }
    }
    value
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterFinishRequest {
    challenge_id: String,
    name: String,
    credential: RegisterPublicKeyCredential,
}

// --- Handlers: initial setup -----------------------------------------------

async fn setup_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    if !admin_state.is_setup_mode() {
        return with_security_headers(Redirect::to("/").into_response());
    }

    let now_secs = now();
    let (pending_email, pending_smtp) = {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &guard.pending
            && p.expires_at <= now_secs
        {
            guard.pending = None;
        }
        match &guard.pending {
            Some(p) => (Some(p.owner_email.clone()), Some(p.smtp.clone())),
            None => (None, None),
        }
    };

    let config = app.config();
    let yaml_smtp = config.admin.as_ref().and_then(|a| a.smtp.as_ref());
    let smtp_host = pending_smtp
        .as_ref()
        .map(|s| s.host.clone())
        .or_else(|| yaml_smtp.map(|s| s.host.clone()))
        .unwrap_or_default();
    let smtp_port = pending_smtp
        .as_ref()
        .map(|s| s.port)
        .or_else(|| yaml_smtp.map(|s| s.port))
        .unwrap_or(587);
    let smtp_from = pending_smtp
        .as_ref()
        .map(|s| s.from.clone())
        .or_else(|| yaml_smtp.map(|s| s.from.clone()))
        .unwrap_or_default();
    let smtp_username = pending_smtp
        .as_ref()
        .and_then(|s| s.username.clone())
        .or_else(|| yaml_smtp.and_then(|s| s.username.clone()))
        .unwrap_or_default();
    let smtp_tls = pending_smtp
        .as_ref()
        .map(|s| s.tls)
        .or_else(|| yaml_smtp.map(|s| s.tls))
        .unwrap_or(SmtpTls::Starttls);
    let owner_email = pending_email.as_deref().unwrap_or("");

    html_response(ui::setup_page(&SetupView {
        pending_email: pending_email.as_deref(),
        owner_email,
        smtp_host: &smtp_host,
        smtp_port,
        smtp_from: &smtp_from,
        smtp_username: &smtp_username,
        smtp_tls,
        msg: query.msg.as_deref(),
        err: query.err.as_deref(),
    }))
}

async fn setup_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<SetupStartForm>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    let Some(expected_token) = admin_state.setup_token() else {
        return with_security_headers(Redirect::to("/").into_response());
    };
    if let Err(retry) = app
        .rate_limiter
        .check("setup:start", app.rate_limits.setup_start)
    {
        tracing::warn!("setup_start rate limit exceeded");
        return too_many_requests_response(retry);
    }
    if !constant_time_eq(form.setup_token.trim(), &expected_token) {
        tracing::warn!("invalid setup token submitted");
        return redirect_with_query("/setup", "err", "Invalid setup token.");
    }

    let owner_email = normalize_email(&form.owner_email);
    if !is_valid_email(&owner_email) {
        return redirect_with_query(
            "/setup",
            "err",
            "Owner email must be a valid email address.",
        );
    }

    let port: u16 = match form.smtp_port.trim().parse() {
        Ok(p) if p > 0 => p,
        _ => return redirect_with_query("/setup", "err", "SMTP port must be between 1 and 65535."),
    };
    let tls = match parse_smtp_tls(&form.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return redirect_with_query("/setup", "err", msg),
    };
    let smtp = SmtpSettings {
        host: form.smtp_host.trim().to_owned(),
        port,
        from: form.smtp_from.trim().to_owned(),
        username: non_empty_trimmed(&form.smtp_username),
        password: if form.smtp_password.is_empty() {
            None
        } else {
            Some(form.smtp_password)
        },
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return redirect_with_query("/setup", "err", &msg);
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
        return redirect_with_query("/setup", "err", &format!("SMTP delivery failed: {e}"));
    }

    let now_secs = now();
    {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if guard.token.is_none() {
            return with_security_headers(Redirect::to("/").into_response());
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
    redirect_with_query(
        "/setup",
        "msg",
        "Verification code sent. Enter the 6-digit code above to complete setup.",
    )
}

async fn setup_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<SetupVerifyForm>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    if !admin_state.is_setup_mode() {
        return with_security_headers(Redirect::to("/").into_response());
    }
    if let Err(retry) = app
        .rate_limiter
        .check("setup:verify", app.rate_limits.setup_verify)
    {
        tracing::warn!("setup_verify rate limit exceeded");
        return too_many_requests_response(retry);
    }

    let invalid = "Invalid or expired verification code.";
    let code = form.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return redirect_with_query("/setup", "err", invalid);
    }

    let now_secs = now();
    let verified = {
        let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
        if guard.token.is_none() {
            return with_security_headers(Redirect::to("/").into_response());
        }
        let Some(pending) = guard.pending.as_mut() else {
            return redirect_with_query(
                "/setup",
                "err",
                "Start setup first to receive a verification code.",
            );
        };
        if pending.expires_at <= now_secs || pending.attempts >= MAX_OTP_ATTEMPTS {
            guard.pending = None;
            return redirect_with_query("/setup", "err", invalid);
        }
        let candidate_hash = hash_otp(&pending.code_salt, &pending.owner_email, code);
        if !constant_time_eq(&candidate_hash, &pending.code_hash) {
            pending.attempts += 1;
            if pending.attempts >= MAX_OTP_ATTEMPTS {
                guard.pending = None;
            }
            return redirect_with_query("/setup", "err", invalid);
        }
        (pending.owner_email.clone(), pending.smtp.clone())
    };

    let (owner_email, smtp) = verified;
    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return redirect_with_query("/setup", "err", "Internal error.");
        }
    };
    let owner_for_store = owner_email.clone();
    match app
        .with_store(move |s| {
            s.complete_initial_setup(&owner_for_store, &smtp_json, db_time(now_secs))
        })
        .await
    {
        Ok(()) => {}
        Err(StoreError::SetupAlreadyCompleted) => {
            let mut guard = admin_state.setup.lock().unwrap_or_else(|e| e.into_inner());
            guard.token = None;
            guard.pending = None;
            return with_security_headers(Redirect::to("/login").into_response());
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot persist initial setup");
            return redirect_with_query("/setup", "err", "Internal error.");
        }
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
            return with_security_headers(Redirect::to("/login").into_response());
        }
    };

    tracing::info!(email = %owner_email, "initial setup completed; owner created");
    let mut res = (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/?msg=Setup+completed.")],
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    with_security_headers(res)
}

// --- Handlers: login & OTP -------------------------------------------------

async fn login_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    if matches!(
        load_session_for(&app, &headers, AdminAction::ViewDashboard).await,
        SessionAuth::Ok(_)
    ) {
        return with_security_headers(Redirect::to("/").into_response());
    }
    html_response(ui::login_page(
        query.email.as_deref(),
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

async fn otp_request<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<OtpRequestForm>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    if let Err(retry) = app
        .rate_limiter
        .check("otp:req:all", app.rate_limits.otp_request_global)
    {
        tracing::warn!("global OTP request rate limit exceeded");
        return too_many_requests_response(retry);
    }
    let normalized_email = normalize_email(&form.email);
    if !normalized_email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("otp:req:{normalized_email}"),
            app.rate_limits.otp_request_per_email,
        )
    {
        tracing::warn!(email = %normalized_email, "per-email OTP request rate limit exceeded");
        return too_many_requests_response(retry);
    }
    let generic_msg = "If that email is authorized, a 6-digit sign-in code has been sent.";
    let role = lookup_user_role(&app, &form.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &form.email, role) else {
        tracing::info!("admin OTP requested for unauthorized email");
        return redirect_login_with_email(&normalized_email, "msg", generic_msg);
    };

    let smtp = match load_smtp_settings(&app).await {
        Ok(Some(smtp)) => smtp,
        Ok(None) => {
            tracing::error!("no SMTP settings configured for OTP delivery");
            return redirect_with_query("/login", "err", "SMTP is not configured.");
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot load SMTP settings");
            return redirect_with_query("/login", "err", "Unable to deliver sign-in email.");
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
        return redirect_with_query("/login", "err", "Unable to send sign-in code right now.");
    }

    if let Err(e) = app
        .mailer
        .send_otp(&smtp, &canonical_email, &code, OTP_TTL_SECS / 60)
        .await
    {
        tracing::error!(error = %e, email = %canonical_email, "cannot send admin OTP email");
        return redirect_with_query("/login", "err", "Unable to deliver sign-in email.");
    }

    tracing::info!(email = %canonical_email, "admin OTP sent");
    redirect_login_with_email(&canonical_email, "msg", generic_msg)
}

async fn otp_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<OtpVerifyForm>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let normalized_email = normalize_email(&form.email);
    if !normalized_email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("otp:ver:{normalized_email}"),
            app.rate_limits.otp_verify_per_email,
        )
    {
        tracing::warn!(email = %normalized_email, "per-email OTP verify rate limit exceeded");
        return too_many_requests_response(retry);
    }
    let invalid = "Invalid or expired sign-in code.";
    let role = lookup_user_role(&app, &form.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &form.email, role) else {
        tracing::info!("admin OTP verify attempted for unauthorized email");
        return redirect_login_with_email(&normalized_email, "err", invalid);
    };
    let code = form.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return redirect_login_with_email(&canonical_email, "err", invalid);
    }

    let now_secs = now();
    let email_lookup = canonical_email.clone();
    let otp = match app
        .with_store(move |s| s.latest_active_admin_otp(&email_lookup, db_time(now_secs)))
        .await
    {
        Ok(Some(otp)) => otp,
        Ok(None) => return redirect_login_with_email(&canonical_email, "err", invalid),
        Err(e) => {
            tracing::error!(error = %e, "cannot query admin OTP");
            return redirect_with_query("/login", "err", "Internal error.");
        }
    };

    if otp.attempts >= MAX_OTP_ATTEMPTS {
        let otp_id = otp.id;
        let _ = app
            .with_store(move |s| s.consume_admin_otp(otp_id, db_time(now_secs)))
            .await;
        return redirect_login_with_email(&canonical_email, "err", invalid);
    }

    let candidate_hash = hash_otp(&otp.code_salt, &canonical_email, code);
    if !constant_time_eq(&candidate_hash, &otp.code_hash) {
        let otp_id = otp.id;
        let _ = app
            .with_store(move |s| s.increment_admin_otp_attempts(otp_id))
            .await;
        return redirect_login_with_email(&canonical_email, "err", invalid);
    }

    let otp_id = otp.id;
    let consumed = match app
        .with_store(move |s| s.consume_admin_otp(otp_id, db_time(now_secs)))
        .await
    {
        Ok(consumed) => consumed,
        Err(e) => {
            tracing::error!(error = %e, "cannot consume admin OTP");
            return redirect_with_query("/login", "err", "Internal error.");
        }
    };
    if !consumed {
        return redirect_login_with_email(&canonical_email, "err", invalid);
    }

    let cookie = match create_session_and_cookie(&app, &canonical_email).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "cannot create admin session");
            return redirect_with_query("/login", "err", "Internal error.");
        }
    };

    tracing::info!(email = %canonical_email, method = "otp", "admin signed in");
    let mut res = (StatusCode::SEE_OTHER, [(LOCATION, "/")]).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    with_security_headers(res)
}

async fn logout<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Some(raw_token) = extract_session_cookie(&headers) {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let lookup = token_hash.clone();
        if let Ok(Some(session)) = app.with_store(move |s| s.get_admin_session(&lookup)).await {
            if !constant_time_eq(&form.csrf_token, &session.csrf_token) {
                return forbidden_response("invalid CSRF token");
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
        .is_some_and(AdminConfig::is_https);
    let mut res = (StatusCode::SEE_OTHER, [(LOCATION, "/login")]).into_response();
    if let Ok(val) = HeaderValue::from_str(&clear_session_cookie(is_https)) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    with_security_headers(res)
}

// --- Handlers: WebAuthn passkey login --------------------------------------

async fn passkey_login_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Json(req): Json<PasskeyStartRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    if admin_state.is_setup_mode() {
        return json_error(StatusCode::CONFLICT, "initial setup is required");
    }
    // No email: the browser offers the passkeys it holds for this site and
    // the chosen one names the account (checked again in finish).
    if req.email.trim().is_empty() {
        let (options, state) = match admin_state.webauthn.start_discoverable_authentication() {
            Ok(pair) => pair,
            Err(e) => {
                tracing::error!(error = %e, "cannot start discoverable passkey authentication");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };
        let challenge_id =
            match admin_state.insert_challenge(PendingCeremony::Discoverable { state }, now()) {
                Ok(id) => id,
                Err(msg) => return json_error(StatusCode::TOO_MANY_REQUESTS, msg),
            };
        return with_security_headers(
            Json(PasskeyAuthStartResponse {
                challenge_id,
                options,
            })
            .into_response(),
        );
    }
    let normalized_email = normalize_email(&req.email);
    if !normalized_email.is_empty()
        && let Err(retry) = app.rate_limiter.check(
            &format!("passkey:start:{normalized_email}"),
            app.rate_limits.passkey_start_per_email,
        )
    {
        tracing::warn!(email = %normalized_email, "passkey login start rate limit exceeded");
        return too_many_requests_json(retry);
    }
    let role = lookup_user_role(&app, &req.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &req.email, role) else {
        return json_error(StatusCode::UNAUTHORIZED, "passkey sign-in unavailable");
    };

    let email_lookup = canonical_email.clone();
    let stored = match app
        .with_store(move |s| s.list_admin_passkeys(&email_lookup))
        .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list passkeys");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    // A corrupt row must not lock the account out of its other passkeys:
    // skip it, log it, and let the owner delete it from the Admins page.
    let passkeys: Vec<Passkey> = stored
        .iter()
        .filter_map(
            |row| match serde_json::from_str::<Passkey>(&row.passkey_json) {
                Ok(passkey) => Some(passkey),
                Err(e) => {
                    tracing::warn!(passkey_id = row.id, error = %e, "skipping corrupt stored passkey");
                    None
                }
            },
        )
        .collect();
    if passkeys.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "No passkey is registered for this account yet. Sign in with an email code first.",
        );
    }

    let (options, auth_state) = match admin_state.webauthn.start_passkey_authentication(&passkeys) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "cannot start passkey authentication");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let challenge_id = match admin_state.insert_challenge(
        PendingCeremony::Authenticate {
            email: canonical_email,
            state: auth_state,
        },
        now(),
    ) {
        Ok(id) => id,
        Err(msg) => return json_error(StatusCode::TOO_MANY_REQUESTS, msg),
    };

    with_security_headers(
        Json(PasskeyAuthStartResponse {
            challenge_id,
            options,
        })
        .into_response(),
    )
}

async fn passkey_login_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAuthFinishRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    let now_secs = now();
    let ceremony = admin_state.take_challenge(&req.challenge_id, now_secs);
    let (canonical_email, auth_result) = match ceremony {
        Some(PendingCeremony::Authenticate { email, state }) => {
            // Re-check policy at completion time.
            let role = lookup_user_role(&app, &email).await;
            let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &email, role)
            else {
                return json_error(StatusCode::FORBIDDEN, "forbidden");
            };
            match admin_state
                .webauthn
                .finish_passkey_authentication(&req.credential, &state)
            {
                Ok(res) => (canonical_email, res),
                Err(e) => {
                    tracing::info!(error = %e, email = %canonical_email, "passkey authentication rejected");
                    return json_error(StatusCode::UNAUTHORIZED, "passkey verification failed");
                }
            }
        }
        Some(PendingCeremony::Discoverable { state }) => {
            match finish_discoverable(&app, admin_state, &req.credential, state).await {
                Ok(pair) => pair,
                Err(resp) => return resp,
            }
        }
        _ => return json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid"),
    };

    let cred_id = URL_SAFE_NO_PAD.encode(auth_result.cred_id().as_slice());
    if let Ok(Some(record)) = app
        .with_store(move |s| s.find_admin_passkey_by_credential_id(&cred_id))
        .await
        && record.email == canonical_email
        && let Ok(mut passkey) = serde_json::from_str::<Passkey>(&record.passkey_json)
    {
        passkey.update_credential(&auth_result);
        if let Ok(updated_json) = serde_json::to_string(&passkey) {
            let pk_id = record.id;
            let device = request_device(&headers);
            let _ = app
                .with_store(move |s| {
                    s.update_admin_passkey_auth(
                        pk_id,
                        &updated_json,
                        db_time(now_secs),
                        device.as_deref(),
                    )
                })
                .await;
        }
    }

    let cookie = match create_session_and_cookie(&app, &canonical_email).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "cannot create admin session");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    tracing::info!(email = %canonical_email, method = "passkey", "admin signed in");
    let mut res = Json(json!({ "ok": true, "redirect": "/" })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(SET_COOKIE, val);
    }
    with_security_headers(res)
}

/// Completes a sign-in without email: the credential's user handle and id must
/// match a stored passkey, whose owner must still be allowed to sign in. Every
/// failure answers the same, so it tells nothing about which accounts exist.
async fn finish_discoverable<B: Backends>(
    app: &Arc<App<B>>,
    admin_state: &AdminState,
    credential: &PublicKeyCredential,
    state: DiscoverableAuthentication,
) -> Result<(String, webauthn_rs::prelude::AuthenticationResult), Response> {
    let rejected = || json_error(StatusCode::UNAUTHORIZED, "passkey verification failed");
    let (user_uuid, cred_id) = admin_state
        .webauthn
        .identify_discoverable_authentication(credential)
        .map_err(|e| {
            tracing::info!(error = %e, "discoverable passkey not identified");
            rejected()
        })?;
    let cred_b64 = URL_SAFE_NO_PAD.encode(cred_id);
    let record = app
        .with_store(move |s| s.find_admin_passkey_by_credential_id(&cred_b64))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "cannot look up passkey");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })?
        .filter(|r| r.user_uuid == user_uuid.to_string())
        .ok_or_else(|| {
            tracing::info!("discoverable passkey is not registered here");
            rejected()
        })?;

    let role = lookup_user_role(app, &record.email).await;
    let Ok((canonical_email, _)) = authorize_admin_login(&app.config(), &record.email, role) else {
        return Err(json_error(StatusCode::FORBIDDEN, "forbidden"));
    };
    let passkey: Passkey = serde_json::from_str(&record.passkey_json).map_err(|e| {
        tracing::warn!(passkey_id = record.id, error = %e, "rejecting corrupt stored passkey");
        rejected()
    })?;
    // The `_v2` variant needs `Credential`, which webauthn-rs only exposes
    // behind a `danger-*` feature; this one checks the same single key.
    #[allow(deprecated)]
    let result = admin_state
        .webauthn
        .finish_discoverable_authentication(credential, state, &[DiscoverableKey::from(&passkey)])
        .map_err(|e| {
            tracing::info!(error = %e, email = %canonical_email, "passkey authentication rejected");
            rejected()
        })?;
    Ok((canonical_email, result))
}

// --- Handlers: dashboard, detail, cancel, rollback -------------------------

#[derive(Debug, Default, Deserialize)]
struct DashboardQuery {
    msg: Option<String>,
    err: Option<String>,
    project: Option<String>,
    env: Option<String>,
    status: Option<String>,
}

async fn dashboard<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<DashboardQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let config = app.config();
    let env_keys: Vec<(String, String)> = config
        .projects
        .iter()
        .flat_map(|(project, pcfg)| {
            pcfg.environments
                .keys()
                .map(move |env| (project.to_string(), env.to_string()))
        })
        .collect();
    let projects: Vec<String> = config.projects.keys().map(ToString::to_string).collect();
    let env_names: Vec<String> = config
        .projects
        .values()
        .flat_map(|p| p.environments.keys().map(ToString::to_string))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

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
                environments.push(EnvironmentSummary {
                    project,
                    environment,
                    current,
                });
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
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::dashboard_page(&ui::DashboardView {
        email: &auth.session.email,
        role: auth.role,
        csrf_token: &auth.session.csrf_token,
        environments: &environments,
        deploys: &deploys,
        denials: &denials,
        passkey_count,
        projects: &projects,
        env_names: &env_names,
        filter_project: filter_project.as_deref(),
        filter_env: filter_env.as_deref(),
        filter_status,
        msg: query.msg.as_deref(),
        err: query.err.as_deref(),
    }))
}

async fn deploy_detail<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let data = app
        .with_store(move |s| {
            let Some(deploy) = s.get(id)? else {
                return Ok(None);
            };
            let history = s.history(&deploy.project, &deploy.environment, 20)?;
            Ok(Some((deploy, history)))
        })
        .await;

    let (deploy, history) = match data {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return with_security_headers(
                (StatusCode::NOT_FOUND, "deploy not found").into_response(),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, deploy = id, "cannot load deploy detail");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::deploy_detail_page(&ui::DeployDetailView {
        email: &auth.session.email,
        role: auth.role,
        csrf_token: &auth.session.csrf_token,
        deploy: &deploy,
        history: &history,
    }))
}

async fn cancel_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let deploy = match app.with_store(move |s| s.get(id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return redirect_with_query("/", "err", "Deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for cancel");
            return redirect_with_query("/", "err", "Internal error.");
        }
    };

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
        now(),
    ) {
        tracing::warn!(email = %auth.session.email, deploy = id, reason = %denial, "admin cancel denied");
        return match denial {
            AdminDenial::InsufficientRole { .. } => forbidden_response("insufficient role"),
            _ => redirect_with_query("/", "err", "Action not permitted."),
        };
    }

    let reason = format!("canceled by {}", auth.session.email);
    let now_secs = now();
    match app
        .with_store(move |s| s.cancel_queued(id, &reason, db_time(now_secs)))
        .await
    {
        Ok(true) => {
            tracing::info!(deploy = id, email = %auth.session.email, "queued deploy canceled by admin");
            redirect_with_query("/", "msg", &format!("Deploy #{id} canceled."))
        }
        Ok(false) => redirect_with_query(
            "/",
            "err",
            &format!("Deploy #{id} is no longer queued and cannot be canceled."),
        ),
        Err(e) => {
            tracing::error!(error = %e, deploy = id, "cannot cancel deploy");
            redirect_with_query("/", "err", "Internal error.")
        }
    }
}

async fn rollback_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let source = match app.with_store(move |s| s.get(source_id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return redirect_with_query("/", "err", "Source deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for rollback");
            return redirect_with_query("/", "err", "Internal error.");
        }
    };

    if source.status != Status::Succeeded {
        return redirect_with_query(
            "/",
            "err",
            "Rollback is only allowed from a previously succeeded deploy.",
        );
    }
    let Some(digest_raw) = source.digest.as_deref() else {
        return redirect_with_query("/", "err", "Source deploy has no recorded digest.");
    };
    let Ok(digest) = Digest::parse(digest_raw) else {
        return redirect_with_query("/", "err", "Source deploy digest is invalid.");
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
                AdminDenial::InsufficientRole { .. } => forbidden_response("insufficient role"),
                _ => redirect_with_query("/", "err", "Action not permitted."),
            };
        }
    };

    let (Some(project_name), Some(env_name)) = (grant.project, grant.environment) else {
        return redirect_with_query("/", "err", "Action not permitted.");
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
                return redirect_with_query("/", "err", "Internal error.");
            }
        }
    };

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

    redirect_with_query(
        "/",
        "msg",
        &format!("Rollback queued as deploy #{new_id} (from #{source_id})."),
    )
}

// --- Handlers: user management (Owner only) --------------------------------

async fn users_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };

    let users = match app
        .with_store(deployer_store::Store::list_admin_users)
        .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list admin users");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::users_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        &users,
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

async fn users_add<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserRoleForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let email = normalize_email(&form.email);
    if !is_valid_email(&email) {
        return redirect_with_query("/users", "err", "Enter a valid email address.");
    }
    let Some(role) = AdminRole::parse(form.role.trim()) else {
        return redirect_with_query("/users", "err", "Invalid role.");
    };

    let actor = auth.session.email.clone();
    let email_for_store = email.clone();
    let now_secs = now();
    match app
        .with_store(move |s| {
            s.upsert_admin_user(&email_for_store, role, Some(&actor), db_time(now_secs))
        })
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, role = role.as_str(), "admin user added/updated");
            redirect_with_query(
                "/users",
                "msg",
                &format!("Saved {email} as {}.", role.as_str()),
            )
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot demote the last remaining owner.")
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot upsert admin user");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

async fn users_role<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserRoleForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let email = normalize_email(&form.email);
    let Some(role) = AdminRole::parse(form.role.trim()) else {
        return redirect_with_query("/users", "err", "Invalid role.");
    };

    let email_for_store = email.clone();
    match app
        .with_store(move |s| s.set_admin_user_role(&email_for_store, role))
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, role = role.as_str(), "admin user role updated");
            redirect_with_query(
                "/users",
                "msg",
                &format!("Updated {email} to {}.", role.as_str()),
            )
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot demote the last remaining owner.")
        }
        Err(StoreError::UserNotFound(_)) => redirect_with_query("/users", "err", "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot update admin user role");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

async fn users_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<UserDeleteForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageUsers).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let email = normalize_email(&form.email);
    let email_for_store = email.clone();
    match app
        .with_store(move |s| s.delete_admin_user(&email_for_store))
        .await
    {
        Ok(()) => {
            tracing::info!(actor = %auth.session.email, target = %email, "admin user removed");
            redirect_with_query("/users", "msg", &format!("Removed {email}."))
        }
        Err(StoreError::LastOwner) => {
            redirect_with_query("/users", "err", "Cannot remove the last remaining owner.")
        }
        Err(StoreError::UserNotFound(_)) => redirect_with_query("/users", "err", "User not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot remove admin user");
            redirect_with_query("/users", "err", "Internal error.")
        }
    }
}

// --- Handlers: SMTP settings (Owner only) ----------------------------------

async fn settings_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };

    let smtp = match load_smtp_settings(&app).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot load SMTP settings");
            None
        }
    };

    html_response(ui::settings_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        smtp.as_ref(),
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

async fn settings_smtp_post<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Form(form): Form<SmtpSettingsForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageSettings).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("owner role required"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }

    let port: u16 = match form.smtp_port.trim().parse() {
        Ok(p) if p > 0 => p,
        _ => {
            return redirect_with_query(
                "/settings",
                "err",
                "SMTP port must be between 1 and 65535.",
            );
        }
    };
    let tls = match parse_smtp_tls(&form.smtp_tls) {
        Ok(t) => t,
        Err(msg) => return redirect_with_query("/settings", "err", msg),
    };
    let username = non_empty_trimmed(&form.smtp_username);
    let password = if !form.smtp_password.is_empty() {
        Some(form.smtp_password)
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
        host: form.smtp_host.trim().to_owned(),
        port,
        from: form.smtp_from.trim().to_owned(),
        username,
        password,
        tls,
    };
    if let Err(msg) = smtp.validate() {
        return redirect_with_query("/settings", "err", &msg);
    }

    let smtp_json = match serde_json::to_string(&smtp) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize SMTP settings");
            return redirect_with_query("/settings", "err", "Internal error.");
        }
    };
    let now_secs = now();
    if let Err(e) = app
        .with_store(move |s| s.set_admin_setting("smtp", &smtp_json, db_time(now_secs)))
        .await
    {
        tracing::error!(error = %e, "cannot persist SMTP settings");
        return redirect_with_query("/settings", "err", "Internal error.");
    }

    tracing::info!(actor = %auth.session.email, host = %smtp.host, port = smtp.port, "SMTP settings updated");
    redirect_with_query("/settings", "msg", "SMTP settings saved.")
}

// --- Handlers: passkey management ------------------------------------------

async fn passkeys_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };

    let email = auth.session.email.clone();
    let passkeys = match app.with_store(move |s| s.list_admin_passkeys(&email)).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list admin passkeys");
            return with_security_headers(
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
            );
        }
    };

    html_response(ui::passkeys_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
        &passkeys,
        query.msg.as_deref(),
        query.err.as_deref(),
    ))
}

fn check_csrf_header(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|actual| constant_time_eq(actual, expected))
}

async fn passkey_register_start<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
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

    let email_lookup = auth.session.email.clone();
    let existing = match app
        .with_store(move |s| s.list_admin_passkeys(&email_lookup))
        .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "cannot list passkeys");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let user_uuid = existing
        .first()
        .and_then(|row| Uuid::parse_str(&row.user_uuid).ok())
        .unwrap_or_else(Uuid::new_v4);

    let exclude_ids: Vec<_> = existing
        .iter()
        .filter_map(|row| serde_json::from_str::<Passkey>(&row.passkey_json).ok())
        .map(|pk| pk.cred_id().clone())
        .collect();
    let exclude = if exclude_ids.is_empty() {
        None
    } else {
        Some(exclude_ids)
    };

    // Password managers list a passkey by its user name, so prefix the product name
    // to tell DeployMatic passkeys apart from others saved for the same email.
    let passkey_label = passkey_user_label(&auth.session.email);
    let (options, reg_state) = match admin_state.webauthn.start_passkey_registration(
        user_uuid,
        &passkey_label,
        &passkey_label,
        exclude,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "cannot start passkey registration");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let challenge_id = match admin_state.insert_challenge(
        PendingCeremony::Register {
            email: auth.session.email,
            user_uuid,
            state: reg_state,
        },
        now(),
    ) {
        Ok(id) => id,
        Err(msg) => return json_error(StatusCode::TOO_MANY_REQUESTS, msg),
    };

    with_security_headers(
        Json(PasskeyRegisterStartResponse {
            challenge_id,
            options: prefer_resident_key(&options),
        })
        .into_response(),
    )
}

async fn passkey_register_finish<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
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

    let name = match validate_passkey_name(&req.name) {
        Ok(name) => name,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };

    let now_secs = now();
    let Some(PendingCeremony::Register {
        email,
        user_uuid,
        state,
    }) = admin_state.take_challenge(&req.challenge_id, now_secs)
    else {
        return json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid");
    };
    if email != auth.session.email {
        return json_error(StatusCode::FORBIDDEN, "challenge belongs to another user");
    }

    let passkey = match admin_state
        .webauthn
        .finish_passkey_registration(&req.credential, &state)
    {
        Ok(pk) => pk,
        Err(e) => {
            tracing::info!(error = %e, email = %email, "passkey registration rejected");
            return json_error(StatusCode::BAD_REQUEST, "passkey registration failed");
        }
    };

    let cred_id = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice());
    let passkey_json = match serde_json::to_string(&passkey) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "cannot serialize passkey");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let user_uuid_str = user_uuid.to_string();
    let email_for_store = email.clone();
    // Labels only: the attestation object was verified above, and nothing here
    // takes part in authentication.
    let aaguid =
        passkey_info::aaguid_from_attestation_object(&req.credential.response.attestation_object);
    let device = request_device(&headers);
    if let Err(e) = app
        .with_store(move |s| {
            let id = s.insert_admin_passkey(
                &email_for_store,
                &user_uuid_str,
                &cred_id,
                &name,
                &passkey_json,
                db_time(now_secs),
            )?;
            s.set_admin_passkey_details(id, aaguid.as_deref(), device.as_deref())
        })
        .await
    {
        tracing::error!(error = %e, "cannot store passkey");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    tracing::info!(email = %email, "admin passkey registered");
    with_security_headers(Json(json!({ "ok": true })).into_response())
}

async fn passkey_rename<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<RenamePasskeyForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    let name = match validate_passkey_name(&form.name) {
        Ok(n) => n,
        Err(msg) => return redirect_with_query("/passkeys", "err", msg),
    };
    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.rename_admin_passkey(id, &email, &name))
        .await
    {
        Ok(true) => redirect_with_query("/passkeys", "msg", "Passkey renamed."),
        Ok(false) => redirect_with_query("/passkeys", "err", "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot rename passkey");
            redirect_with_query("/passkeys", "err", "Internal error.")
        }
    }
}

async fn passkey_delete<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let auth = match load_session_for(&app, &headers, AdminAction::ManageOwnPasskeys).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    if !constant_time_eq(&form.csrf_token, &auth.session.csrf_token) {
        return forbidden_response("invalid CSRF token");
    }
    let email = auth.session.email.clone();
    match app
        .with_store(move |s| s.delete_admin_passkey(id, &email))
        .await
    {
        Ok(true) => {
            tracing::info!(passkey = id, email = %auth.session.email, "admin passkey deleted");
            redirect_with_query("/passkeys", "msg", "Passkey deleted.")
        }
        Ok(false) => redirect_with_query("/passkeys", "err", "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete passkey");
            redirect_with_query("/passkeys", "err", "Internal error.")
        }
    }
}

async fn styleguide_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
) -> Response {
    if is_setup_mode(&app) {
        return with_security_headers(Redirect::to("/setup").into_response());
    }
    let auth = match load_session_for(&app, &headers, AdminAction::ViewDashboard).await {
        SessionAuth::Ok(a) => a,
        SessionAuth::Unauthenticated => {
            return with_security_headers(Redirect::to("/login").into_response());
        }
        SessionAuth::Forbidden => return forbidden_response("forbidden"),
    };
    html_response(ui::styleguide_page(
        &auth.session.email,
        auth.role,
        &auth.session.csrf_token,
    ))
}
