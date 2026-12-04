//! Embedded admin panel mounted at `/` when `admin:` is configured.
//!
//! Authentication supports email one-time codes (initial login & recovery) and
//! WebAuthn passkeys (normal login). Every authorization decision goes through
//! `deployer-policy`.

mod ui;

use std::collections::HashMap;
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
use deployer_config::AdminConfig;
use deployer_policy::{AdminAction, authorize_admin, authorize_admin_login};
use deployer_store::{AdminSession, NewDeploy, Status};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn,
    WebauthnBuilder,
};

use crate::admin::ui::EnvironmentSummary;
use crate::mailer::Mailer;
use crate::pipeline::{self, Accepted};
use crate::{App, Backends, db_time, now};

const SESSION_COOKIE_NAME: &str = "deployer_session";
const OTP_TTL_SECS: u64 = 600;
const MAX_OTP_ATTEMPTS: i64 = 5;
const CHALLENGE_TTL_SECS: u64 = 300;
const MAX_PENDING_CHALLENGES: usize = 256;
const DASHBOARD_DEPLOY_LIMIT: u32 = 50;
const DASHBOARD_DENIAL_LIMIT: u32 = 30;
const MAX_PASSKEY_NAME_LEN: usize = 64;

const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                          connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Runtime state for the admin panel (only constructed when `config.admin` is `Some`).
pub(crate) struct AdminState {
    webauthn: Webauthn,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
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
}

struct PendingChallenge {
    expires_at: u64,
    ceremony: PendingCeremony,
}

impl AdminState {
    pub(crate) fn new(admin: &AdminConfig) -> Result<Self, String> {
        let origin =
            Url::parse(&admin.public_url).map_err(|e| format!("invalid admin.public_url: {e}"))?;
        let webauthn = WebauthnBuilder::new(admin.rp_id(), &origin)
            .map_err(|e| format!("cannot configure WebAuthn: {e}"))?
            .rp_name("deployer")
            .build()
            .map_err(|e| format!("cannot build WebAuthn engine: {e}"))?;
        Ok(Self {
            webauthn,
            challenges: Mutex::new(HashMap::new()),
        })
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
    Router::new()
        .route("/assets/admin.css", get(asset_css))
        .route("/assets/admin.js", get(asset_js))
        .route("/", get(dashboard::<B>))
        .route("/login", get(login_get::<B>))
        .route("/auth/otp/request", post(otp_request::<B>))
        .route("/auth/otp/verify", post(otp_verify::<B>))
        .route("/auth/passkey/start", post(passkey_login_start::<B>))
        .route("/auth/passkey/finish", post(passkey_login_finish::<B>))
        .route("/auth/logout", post(logout::<B>))
        .route("/passkeys", get(passkeys_get::<B>))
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
}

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

fn redirect_with_query(path: &str, key: &str, value: &str) -> Response {
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    with_security_headers(Redirect::to(&format!("{path}?{encoded}")).into_response())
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

// --- Crypto, cookie & CSRF helpers -----------------------------------------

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

async fn load_valid_session<B: Backends>(
    app: &App<B>,
    headers: &HeaderMap,
    action: AdminAction<'_>,
) -> Option<AdminSession> {
    let raw_token = extract_session_cookie(headers)?;
    let token_hash = sha256_hex(raw_token.as_bytes());
    let session = app
        .with_store(move |s| s.get_admin_session(&token_hash))
        .await
        .ok()??;
    let expires_at = u64::try_from(session.expires_at).unwrap_or(0);
    authorize_admin(&app.config, &session.email, expires_at, action, now()).ok()?;
    Some(session)
}

async fn create_session_and_cookie<B: Backends>(
    app: &App<B>,
    email: &str,
) -> Result<String, String> {
    let admin_cfg = app
        .config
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

// --- Query & form types ----------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct FlashQuery {
    msg: Option<String>,
    err: Option<String>,
    email: Option<String>,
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
    options: CreationChallengeResponse,
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterFinishRequest {
    challenge_id: String,
    name: String,
    credential: RegisterPublicKeyCredential,
}

// --- Handlers: login & OTP -------------------------------------------------

async fn login_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if load_valid_session(&app, &headers, AdminAction::ViewDashboard)
        .await
        .is_some()
    {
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
    let generic_msg = "If that email is authorized, a 6-digit sign-in code has been sent.";
    let Ok(canonical_email) = authorize_admin_login(&app.config, &form.email) else {
        tracing::info!("admin OTP requested for unauthorized email");
        return redirect_with_query("/login", "msg", generic_msg);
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
        .send_otp(&canonical_email, &code, OTP_TTL_SECS / 60)
        .await
    {
        tracing::error!(error = %e, email = %canonical_email, "cannot send admin OTP email");
        return redirect_with_query("/login", "err", "Unable to deliver sign-in email.");
    }

    tracing::info!(email = %canonical_email, "admin OTP sent");
    let qs: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("email", &canonical_email)
        .append_pair("msg", generic_msg)
        .finish();
    with_security_headers(Redirect::to(&format!("/login?{qs}")).into_response())
}

async fn otp_verify<B: Backends>(
    State(app): State<Arc<App<B>>>,
    Form(form): Form<OtpVerifyForm>,
) -> Response {
    let invalid = "Invalid or expired sign-in code.";
    let Ok(canonical_email) = authorize_admin_login(&app.config, &form.email) else {
        tracing::info!("admin OTP verify attempted for unauthorized email");
        return redirect_with_query("/login", "err", invalid);
    };
    let code = form.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return redirect_with_query("/login", "err", invalid);
    }

    let now_secs = now();
    let email_lookup = canonical_email.clone();
    let otp = match app
        .with_store(move |s| s.latest_active_admin_otp(&email_lookup, db_time(now_secs)))
        .await
    {
        Ok(Some(otp)) => otp,
        Ok(None) => return redirect_with_query("/login", "err", invalid),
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
        return redirect_with_query("/login", "err", invalid);
    }

    let candidate_hash = hash_otp(&otp.code_salt, &canonical_email, code);
    if !constant_time_eq(&candidate_hash, &otp.code_hash) {
        let otp_id = otp.id;
        let _ = app
            .with_store(move |s| s.increment_admin_otp_attempts(otp_id))
            .await;
        return redirect_with_query("/login", "err", invalid);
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
        return redirect_with_query("/login", "err", invalid);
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
                return with_security_headers(
                    (StatusCode::FORBIDDEN, "invalid CSRF token").into_response(),
                );
            }
            let _ = app
                .with_store(move |s| s.delete_admin_session(&token_hash))
                .await;
        }
    }
    let is_https = app.config.admin.as_ref().is_some_and(AdminConfig::is_https);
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
    let Ok(canonical_email) = authorize_admin_login(&app.config, &req.email) else {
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
    if stored.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "No passkey is registered for this account yet. Sign in with an email code first.",
        );
    }

    let passkeys: Vec<Passkey> = match stored
        .iter()
        .map(|row| serde_json::from_str::<Passkey>(&row.passkey_json))
        .collect()
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "corrupt stored passkey");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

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
    Json(req): Json<PasskeyAuthFinishRequest>,
) -> Response {
    let Some(admin_state) = app.admin.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "admin panel is disabled");
    };
    let now_secs = now();
    let Some(PendingCeremony::Authenticate { email, state }) =
        admin_state.take_challenge(&req.challenge_id, now_secs)
    else {
        return json_error(StatusCode::BAD_REQUEST, "challenge expired or invalid");
    };

    // Re-check policy at completion time.
    let Ok(canonical_email) = authorize_admin_login(&app.config, &email) else {
        return json_error(StatusCode::FORBIDDEN, "forbidden");
    };

    let auth_result = match admin_state
        .webauthn
        .finish_passkey_authentication(&req.credential, &state)
    {
        Ok(res) => res,
        Err(e) => {
            tracing::info!(error = %e, email = %canonical_email, "passkey authentication rejected");
            return json_error(StatusCode::UNAUTHORIZED, "passkey verification failed");
        }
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
            let _ = app
                .with_store(move |s| {
                    s.update_admin_passkey_auth(pk_id, &updated_json, db_time(now_secs))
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

// --- Handlers: dashboard, cancel, rollback ---------------------------------

async fn dashboard<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ViewDashboard).await else {
        return with_security_headers(Redirect::to("/login").into_response());
    };

    let env_keys: Vec<(String, String)> = app
        .config
        .projects
        .iter()
        .flat_map(|(project, pcfg)| {
            pcfg.environments
                .keys()
                .map(move |env| (project.to_string(), env.to_string()))
        })
        .collect();
    let email = session.email.clone();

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
            let deploys = s.recent_deploys(DASHBOARD_DEPLOY_LIMIT)?;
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
        email: &session.email,
        csrf_token: &session.csrf_token,
        environments: &environments,
        deploys: &deploys,
        denials: &denials,
        passkey_count,
        msg: query.msg.as_deref(),
        err: query.err.as_deref(),
    }))
}

async fn cancel_deploy<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ViewDashboard).await else {
        return with_security_headers(Redirect::to("/login").into_response());
    };
    if !constant_time_eq(&form.csrf_token, &session.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "invalid CSRF token").into_response(),
        );
    }

    let deploy = match app.with_store(move |s| s.get(id)).await {
        Ok(Some(d)) => d,
        Ok(None) => return redirect_with_query("/", "err", "Deploy not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot load deploy for cancel");
            return redirect_with_query("/", "err", "Internal error.");
        }
    };

    let expires_at = u64::try_from(session.expires_at).unwrap_or(0);
    if let Err(denial) = authorize_admin(
        &app.config,
        &session.email,
        expires_at,
        AdminAction::CancelQueuedDeploy {
            project: &deploy.project,
            environment: &deploy.environment,
        },
        now(),
    ) {
        tracing::warn!(email = %session.email, deploy = id, reason = %denial, "admin cancel denied");
        return redirect_with_query("/", "err", "Action not permitted.");
    }

    let reason = format!("canceled by {}", session.email);
    let now_secs = now();
    match app
        .with_store(move |s| s.cancel_queued(id, &reason, db_time(now_secs)))
        .await
    {
        Ok(true) => {
            tracing::info!(deploy = id, email = %session.email, "queued deploy canceled by admin");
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
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ViewDashboard).await else {
        return with_security_headers(Redirect::to("/login").into_response());
    };
    if !constant_time_eq(&form.csrf_token, &session.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "invalid CSRF token").into_response(),
        );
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
    let expires_at = u64::try_from(session.expires_at).unwrap_or(0);
    let grant = match authorize_admin(
        &app.config,
        &session.email,
        expires_at,
        AdminAction::Rollback {
            project: &source.project,
            environment: &source.environment,
        },
        now_secs,
    ) {
        Ok(grant) => grant,
        Err(denial) => {
            tracing::warn!(email = %session.email, source_deploy = source_id, reason = %denial, "admin rollback denied");
            return redirect_with_query("/", "err", "Action not permitted.");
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

// --- Handlers: passkey management ------------------------------------------

async fn passkeys_get<B: Backends>(
    State(app): State<Arc<App<B>>>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ManageOwnPasskeys).await
    else {
        return with_security_headers(Redirect::to("/login").into_response());
    };

    let email = session.email.clone();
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
        &session.email,
        &session.csrf_token,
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
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ManageOwnPasskeys).await
    else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !check_csrf_header(&headers, &session.csrf_token) {
        return json_error(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let email_lookup = session.email.clone();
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

    // Reuse the admin's existing WebAuthn user UUID so multiple passkeys share one user handle.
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

    let (options, reg_state) = match admin_state.webauthn.start_passkey_registration(
        user_uuid,
        &session.email,
        &session.email,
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
            email: session.email,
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
            options,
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
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ManageOwnPasskeys).await
    else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !check_csrf_header(&headers, &session.csrf_token) {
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
    if email != session.email {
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
    if let Err(e) = app
        .with_store(move |s| {
            s.insert_admin_passkey(
                &email_for_store,
                &user_uuid_str,
                &cred_id,
                &name,
                &passkey_json,
                db_time(now_secs),
            )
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
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ManageOwnPasskeys).await
    else {
        return with_security_headers(Redirect::to("/login").into_response());
    };
    if !constant_time_eq(&form.csrf_token, &session.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "invalid CSRF token").into_response(),
        );
    }
    let name = match validate_passkey_name(&form.name) {
        Ok(n) => n,
        Err(msg) => return redirect_with_query("/passkeys", "err", msg),
    };
    let email = session.email.clone();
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
    let Some(session) = load_valid_session(&app, &headers, AdminAction::ManageOwnPasskeys).await
    else {
        return with_security_headers(Redirect::to("/login").into_response());
    };
    if !constant_time_eq(&form.csrf_token, &session.csrf_token) {
        return with_security_headers(
            (StatusCode::FORBIDDEN, "invalid CSRF token").into_response(),
        );
    }
    let email = session.email.clone();
    match app
        .with_store(move |s| s.delete_admin_passkey(id, &email))
        .await
    {
        Ok(true) => {
            tracing::info!(passkey = id, email = %session.email, "admin passkey deleted");
            redirect_with_query("/passkeys", "msg", "Passkey deleted.")
        }
        Ok(false) => redirect_with_query("/passkeys", "err", "Passkey not found."),
        Err(e) => {
            tracing::error!(error = %e, "cannot delete passkey");
            redirect_with_query("/passkeys", "err", "Internal error.")
        }
    }
}
