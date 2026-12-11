//! End-to-end integration tests for the embedded admin panel (email OTP,
//! sessions, CSRF, passkey endpoints, queued-deploy cancellation, and
//! digest-pinned rollback).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deployer::{
    App, Backends, Job, Mailer, NoopMailer, NoopNotifier, NoopReporter, SmtpSettings, TargetRunner,
    router,
};
use deployer_artifact::{ArtifactError, CosignIdentity, Digest, Resolver, SignatureVerifier};
use deployer_config::{AdminRole, Config, Target};
use deployer_oidc::{JwksFetcher, OidcError};
use deployer_store::{Denial, NewDeploy, Status, Store};
use jsonwebtoken::jwk::JwkSet;
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};

const JWK: &str = include_str!("../../core/oidc/tests/fixtures/test-only-rsa-a.jwk.json");

const CONFIG_NO_ADMIN: &str = r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#;

const CONFIG_WITH_ADMIN: &str = r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
admin:
  public_url: http://localhost:8080
  emails:
    - ops@example.com
    - second@example.com
  session_ttl_secs: 3600
  smtp:
    host: smtp.example.com
    from: deployer@example.com
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#;

// --- Fakes -----------------------------------------------------------------

struct Fetcher;
impl JwksFetcher for Fetcher {
    async fn fetch(&self, _issuer: &str) -> Result<JwkSet, OidcError> {
        Ok(JwkSet {
            keys: vec![serde_json::from_str(JWK).expect("jwk")],
        })
    }
}

fn digest_for(version: &str) -> String {
    let digits: String = version.chars().filter(char::is_ascii_digit).collect();
    format!("sha256:{:0>64}", digits)
}

#[derive(Default)]
struct CountingResolver {
    calls: AtomicUsize,
}

impl Resolver for CountingResolver {
    async fn resolve(&self, _image: &str, tag: &str) -> Result<Digest, ArtifactError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Digest::parse(&digest_for(tag))
    }
}

#[derive(Default)]
struct RecordingVerifier {
    verified: Mutex<Vec<String>>,
}

impl SignatureVerifier for RecordingVerifier {
    async fn verify(
        &self,
        image: &str,
        digest: &Digest,
        _identity: &CosignIdentity,
    ) -> Result<(), ArtifactError> {
        self.verified
            .lock()
            .expect("lock")
            .push(format!("{image}@{digest}"));
        Ok(())
    }
}

#[derive(Default)]
struct RecordingRunner {
    jobs: Mutex<Vec<Job>>,
    delay_ms: u64,
}

impl TargetRunner for RecordingRunner {
    async fn run(&self, _target: &Target, job: &Job) -> Result<(), String> {
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        self.jobs.lock().expect("lock").push(job.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeMailer {
    sent: Mutex<Vec<(SmtpSettings, String, String)>>,
}

impl FakeMailer {
    fn last_code(&self, email: &str) -> Option<String> {
        self.sent
            .lock()
            .expect("lock")
            .iter()
            .rev()
            .find(|(_, to, _)| to == email)
            .map(|(_, _, code)| code.clone())
    }

    fn last_smtp(&self) -> Option<SmtpSettings> {
        self.sent
            .lock()
            .expect("lock")
            .last()
            .map(|(smtp, _, _)| smtp.clone())
    }

    fn count(&self) -> usize {
        self.sent.lock().expect("lock").len()
    }
}

impl Mailer for FakeMailer {
    async fn send_otp(
        &self,
        smtp: &SmtpSettings,
        to: &str,
        code: &str,
        _expires_minutes: u64,
    ) -> Result<(), String> {
        if smtp.host == "broken.invalid" {
            return Err("connection refused".into());
        }
        self.sent
            .lock()
            .expect("lock")
            .push((smtp.clone(), to.to_owned(), code.to_owned()));
        Ok(())
    }
}

struct AdminFakes;
impl Backends for AdminFakes {
    type Fetcher = Fetcher;
    type Resolver = CountingResolver;
    type Verifier = RecordingVerifier;
    type Runner = RecordingRunner;
    type Mailer = FakeMailer;
    type Reporter = NoopReporter;
    type Notifier = NoopNotifier;
}

struct DisabledFakes;
impl Backends for DisabledFakes {
    type Fetcher = Fetcher;
    type Resolver = CountingResolver;
    type Verifier = RecordingVerifier;
    type Runner = RecordingRunner;
    type Mailer = NoopMailer;
    type Reporter = NoopReporter;
    type Notifier = NoopNotifier;
}

struct AdminHarness {
    base: String,
    http: reqwest::Client,
    app: Arc<App<AdminFakes>>,
}

async fn start_admin_with_store(delay_ms: u64, store: Store) -> AdminHarness {
    let app = Arc::new(
        App::<AdminFakes>::new(
            Config::from_yaml(CONFIG_WITH_ADMIN).expect("config"),
            Fetcher,
            CountingResolver::default(),
            RecordingVerifier::default(),
            RecordingRunner {
                delay_ms,
                ..Default::default()
            },
            FakeMailer::default(),
            NoopReporter,
            NoopNotifier,
            store,
        )
        .expect("app"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, service).await });
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("client");
    AdminHarness {
        base: format!("http://{addr}"),
        http,
        app,
    }
}

async fn start_admin(delay_ms: u64) -> AdminHarness {
    let store = Store::open_in_memory().expect("store");
    let smtp_json =
        r#"{"host":"smtp.example.com","port":587,"from":"deployer@example.com","tls":"starttls"}"#;
    store
        .complete_initial_setup("ops@example.com", smtp_json, 1)
        .expect("seed owner");
    store
        .upsert_admin_user(
            "second@example.com",
            AdminRole::Admin,
            Some("ops@example.com"),
            1,
        )
        .expect("seed second admin");
    start_admin_with_store(delay_ms, store).await
}

async fn start_admin_fresh() -> AdminHarness {
    start_admin_with_store(0, Store::open_in_memory().expect("store")).await
}

fn extract_cookie_header(res: &reqwest::Response) -> Option<String> {
    res.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

async fn post_form(
    h: &AdminHarness,
    path: &str,
    cookie: Option<&str>,
    pairs: &[(&str, &str)],
) -> reqwest::Response {
    let mut req = h
        .http
        .post(format!("{}{path}", h.base))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body(pairs));
    if let Some(c) = cookie {
        req = req.header(reqwest::header::COOKIE, c);
    }
    req.send().await.expect("post form")
}

/// Logs in via email OTP and returns `(cookie_header, csrf_token)`.
async fn login_with_otp(h: &AdminHarness, email: &str) -> (String, String) {
    let req_res = post_form(h, "/auth/otp/request", None, &[("email", email)]).await;
    assert_eq!(req_res.status(), StatusCode::SEE_OTHER);
    let code = h
        .app
        .mailer
        .last_code(&email.to_ascii_lowercase())
        .expect("otp email sent");

    let verify_res = post_form(
        h,
        "/auth/otp/verify",
        None,
        &[("email", email), ("code", &code)],
    )
    .await;
    assert_eq!(verify_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        verify_res
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );
    let cookie = extract_cookie_header(&verify_res).expect("session cookie");

    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("state")
        .json()
        .await
        .expect("state json");
    let csrf = state["user"]["csrf_token"]
        .as_str()
        .expect("csrf_token in /api/admin/state")
        .to_owned();
    (cookie, csrf)
}

// --- Tests -----------------------------------------------------------------

#[tokio::test]
async fn admin_routes_are_not_mounted_when_disabled() {
    let app = Arc::new(
        App::<DisabledFakes>::new(
            Config::from_yaml(CONFIG_NO_ADMIN).expect("config"),
            Fetcher,
            CountingResolver::default(),
            RecordingVerifier::default(),
            RecordingRunner::default(),
            NoopMailer,
            NoopReporter,
            NoopNotifier,
            Store::open_in_memory().expect("store"),
        )
        .expect("app"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, router(app)).await });
    let client = reqwest::Client::new();

    assert_eq!(
        client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .expect("healthz")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/"))
            .send()
            .await
            .expect("root")
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/login"))
            .send()
            .await
            .expect("login")
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn otp_login_security_dashboard_csrf_and_logout() {
    let h = start_admin(0).await;

    // Seed a denial so we can verify it renders on the dashboard.
    h.app
        .store
        .record_denial(&Denial {
            at: 1_700_000_000,
            issuer: "https://token.actions.githubusercontent.com",
            subject: Some("repo:evil/app:ref:main"),
            project: "app",
            environment: "production",
            version: Some("v1.0.0"),
            reason: "no allow rule matches the token",
        })
        .expect("record denial");

    // Unauthenticated `/` serves the embedded SPA shell with strict security headers,
    // and `/api/admin/state` reports unauthenticated (`user: null`).
    let res = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        res.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(res.headers().contains_key("content-security-policy"));
    let shell = res.text().await.expect("spa shell");
    assert!(shell.contains("<div id=\"app\"></div>"));

    let unauth_state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .send()
        .await
        .expect("get /api/admin/state")
        .json()
        .await
        .expect("state json");
    assert_eq!(unauth_state["setup_mode"], false);
    assert!(unauth_state["user"].is_null());

    // Unauthorized email gets the same redirect without sending any email.
    let res = post_form(
        &h,
        "/auth/otp/request",
        None,
        &[("email", "stranger@example.com")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.app.mailer.count(), 0);

    // Authorized email receives a 6-digit OTP; wrong code fails; replay fails.
    let res = post_form(
        &h,
        "/auth/otp/request",
        None,
        &[("email", "OPS@example.com")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let code = h.app.mailer.last_code("ops@example.com").expect("code");
    assert_eq!(code.len(), 6);

    let wrong = post_form(
        &h,
        "/auth/otp/verify",
        None,
        &[("email", "ops@example.com"), ("code", "000000")],
    )
    .await;
    assert!(extract_cookie_header(&wrong).is_none());

    let ok = post_form(
        &h,
        "/auth/otp/verify",
        None,
        &[("email", "ops@example.com"), ("code", &code)],
    )
    .await;
    let cookie = extract_cookie_header(&ok).expect("session cookie");

    // Replay of the same OTP code is rejected.
    let replay = post_form(
        &h,
        "/auth/otp/verify",
        None,
        &[("email", "ops@example.com"), ("code", &code)],
    )
    .await;
    assert!(extract_cookie_header(&replay).is_none());

    // Authenticated dashboard API returns security headers and recorded denial.
    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("authed state")
        .json()
        .await
        .expect("state json");
    assert_eq!(state["user"]["email"], "ops@example.com");
    let csrf = state["user"]["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_owned();

    let dash = h
        .http
        .get(format!("{}/api/admin/dashboard", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("dashboard");
    assert_eq!(dash.status(), StatusCode::OK);
    let dash_json: serde_json::Value = dash.json().await.expect("dash json");
    assert_eq!(dash_json["denials"][0]["subject"], "repo:evil/app:ref:main");

    // Logout with bad CSRF is rejected with 403.
    let bad_logout = post_form(
        &h,
        "/auth/logout",
        Some(&cookie),
        &[("csrf_token", "wrong-token")],
    )
    .await;
    assert_eq!(bad_logout.status(), StatusCode::FORBIDDEN);

    // Logout with valid CSRF invalidates the session.
    let logout = post_form(
        &h,
        "/auth/logout",
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);

    let after = h
        .http
        .get(format!("{}/api/admin/dashboard", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("after logout");
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_rollback_deploys_pinned_digest_without_resolving_tag() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;

    // Seed a succeeded deploy v1.0.0 with digest D1 and a failed deploy v2.0.0.
    let d1 = digest_for("v1.0.0");
    let claims = json!({ "sub": "repo:owner/app:environment:production" });
    let id1 = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v1.0.0",
            issuer: "https://token.actions.githubusercontent.com",
            subject: Some("repo:owner/app:environment:production"),
            claims: &claims,
            requested_at: 100,
        })
        .expect("create1");
    h.app.store.set_digest(id1, &d1).expect("digest");
    h.app.store.finish(id1, None, 105).expect("finish1");

    let id_failed = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v2.0.0",
            issuer: "https://token.actions.githubusercontent.com",
            subject: Some("repo:owner/app:environment:production"),
            claims: &claims,
            requested_at: 110,
        })
        .expect("create_failed");
    h.app
        .store
        .finish(id_failed, Some("boom"), 115)
        .expect("finish_failed");

    // Rolling back a failed deploy is rejected.
    let res = post_form(
        &h,
        &format!("/deploys/{id_failed}/rollback"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let loc = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.contains("err="), "expected error redirect, got {loc}");

    // Rolling back id1 queues a new deploy pinned to D1.
    let res = post_form(
        &h,
        &format!("/deploys/{id1}/rollback"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    // Wait for the background rollback job to complete.
    let mut completed = None;
    for _ in 0..100 {
        let deploys = h.app.store.recent_deploys(10).expect("recent");
        if let Some(d) = deploys.into_iter().find(|d| d.issuer == "admin")
            && d.status.is_final()
        {
            completed = Some(d);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rollback = completed.expect("rollback finished");
    assert_eq!(rollback.status, Status::Succeeded);
    assert_eq!(rollback.digest.as_deref(), Some(d1.as_str()));
    assert_eq!(rollback.subject.as_deref(), Some("ops@example.com"));

    // Crucial security invariant: rollback NEVER calls Resolver, ALWAYS calls SignatureVerifier!
    assert_eq!(h.app.resolver.calls.load(Ordering::SeqCst), 0);
    let verified = h.app.signatures.verified.lock().expect("lock").clone();
    assert_eq!(verified, vec![format!("ghcr.io/owner/app@{d1}")]);
    let jobs = h.app.runner.jobs.lock().expect("lock").clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].digest, d1);
}

#[tokio::test]
async fn admin_can_cancel_queued_deploy() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;

    let claims = json!({ "sub": "repo:owner/app:environment:production" });
    let id = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v1.2.3",
            issuer: "https://token.actions.githubusercontent.com",
            subject: Some("repo:owner/app:environment:production"),
            claims: &claims,
            requested_at: 100,
        })
        .expect("create queued");

    let res = post_form(
        &h,
        &format!("/deploys/{id}/cancel"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    let rec = h.app.store.get(id).expect("get").expect("exists");
    assert_eq!(rec.status, Status::Canceled);
    assert_eq!(rec.error.as_deref(), Some("canceled by ops@example.com"));
}

#[tokio::test]
async fn passkey_endpoints_enforce_auth_csrf_and_ownership() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;

    // Passkey login start rejects unknown email and accounts without passkeys.
    let unauth = h
        .http
        .post(format!("{}/auth/passkey/start", h.base))
        .json(&json!({ "email": "stranger@example.com" }))
        .send()
        .await
        .expect("passkey start unauth");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let none_yet = h
        .http
        .post(format!("{}/auth/passkey/start", h.base))
        .json(&json!({ "email": "ops@example.com" }))
        .send()
        .await
        .expect("passkey start none");
    assert_eq!(none_yet.status(), StatusCode::BAD_REQUEST);

    // Registration start requires CSRF header.
    let no_csrf = h
        .http
        .post(format!("{}/passkeys/register/start", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("reg start no csrf");
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let reg_start = h
        .http
        .post(format!("{}/passkeys/register/start", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .expect("reg start ok");
    assert_eq!(reg_start.status(), StatusCode::OK);
    let body: Value = reg_start.json().await.expect("json");
    assert!(body["challenge_id"].as_str().is_some());
    assert_eq!(body["options"]["publicKey"]["rp"]["id"], "localhost");
    assert_eq!(body["options"]["publicKey"]["rp"]["name"], "DeployMatic");
    assert_eq!(
        body["options"]["publicKey"]["user"]["name"],
        "DeployMatic:ops@example.com"
    );
    assert_eq!(
        body["options"]["publicKey"]["user"]["displayName"],
        "DeployMatic:ops@example.com"
    );
    // New passkeys are asked to be discoverable, for sign-in without email.
    assert_eq!(
        body["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
        "preferred"
    );

    // Passkey rename/delete is scoped to the authenticated admin's own passkeys.
    let other_pk = h
        .app
        .store
        .insert_admin_passkey(
            "second@example.com",
            "00000000-0000-0000-0000-000000000002",
            "other-cred",
            "Other Key",
            "{}",
            100,
        )
        .expect("insert other");
    let own_pk = h
        .app
        .store
        .insert_admin_passkey(
            "ops@example.com",
            "00000000-0000-0000-0000-000000000001",
            "own-cred",
            "My Key",
            "{}",
            100,
        )
        .expect("insert own");

    let _ = post_form(
        &h,
        &format!("/passkeys/{other_pk}/delete"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert_eq!(
        h.app
            .store
            .list_admin_passkeys("second@example.com")
            .expect("list")
            .len(),
        1
    );

    let _ = post_form(
        &h,
        &format!("/passkeys/{own_pk}/rename"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str()), ("name", "Work Laptop")],
    )
    .await;
    let own_list = h
        .app
        .store
        .list_admin_passkeys("ops@example.com")
        .expect("list");
    assert_eq!(own_list[0].name, "Work Laptop");

    // The list API describes each passkey: provider from a known AAGUID, kind from
    // the stored credential flags, and the devices it was registered / used from.
    h.app
        .store
        .set_admin_passkey_details(
            own_pk,
            Some("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"),
            Some("Chrome on macOS"),
        )
        .expect("details");
    let listed: Value = h
        .http
        .get(format!("{}/api/admin/passkeys", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("list passkeys")
        .json()
        .await
        .expect("json");
    let own = listed["passkeys"]
        .as_array()
        .expect("array")
        .iter()
        .find(|p| p["id"] == own_pk)
        .expect("own passkey listed");
    assert_eq!(own["provider"], "Google Password Manager");
    assert_eq!(own["kind"], "unknown");
    assert_eq!(own["created_device"], "Chrome on macOS");
    assert!(own["last_used_device"].is_null());

    let _ = post_form(
        &h,
        &format!("/passkeys/{own_pk}/delete"),
        Some(&cookie),
        &[("csrf_token", csrf.as_str())],
    )
    .await;
    assert!(
        h.app
            .store
            .list_admin_passkeys("ops@example.com")
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn setup_mode_verifies_token_smtp_and_otp_before_creating_owner() {
    let h = start_admin_fresh().await;

    // Without an owner in SQLite, setup mode is active and a token was generated.
    let setup_token = h.app.setup_token().expect("setup token generated");
    assert!(!setup_token.is_empty());

    // `/` serves the SPA shell and `/api/admin/state` reports `setup_mode: true`
    // pre-filled from YAML SMTP defaults.
    let root = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    assert_eq!(root.status(), StatusCode::OK);

    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .send()
        .await
        .expect("get /api/admin/state")
        .json()
        .await
        .expect("state json");
    assert_eq!(state["setup_mode"], true);
    assert_eq!(state["setup_defaults"]["smtp_host"], "smtp.example.com");

    // Wrong setup token is rejected without sending any email.
    let bad_tok = post_form(
        &h,
        "/setup/start",
        None,
        &[
            ("setup_token", "wrong-token"),
            ("owner_email", "boss@example.com"),
            ("smtp_host", "127.0.0.1"),
            ("smtp_port", "1025"),
            ("smtp_from", "deployer@example.com"),
            ("smtp_tls", "none"),
        ],
    )
    .await;
    assert_eq!(bad_tok.status(), StatusCode::SEE_OTHER);
    assert!(
        bad_tok
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("str")
            .contains("Invalid+setup+token")
    );
    assert_eq!(h.app.mailer.count(), 0);

    // Broken SMTP fails cleanly and keeps setup mode active so user can retry.
    let bad_smtp = post_form(
        &h,
        "/setup/start",
        None,
        &[
            ("setup_token", setup_token.as_str()),
            ("owner_email", "boss@example.com"),
            ("smtp_host", "broken.invalid"),
            ("smtp_port", "1025"),
            ("smtp_from", "deployer@example.com"),
            ("smtp_tls", "none"),
        ],
    )
    .await;
    assert_eq!(bad_smtp.status(), StatusCode::SEE_OTHER);
    assert!(
        bad_smtp
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("str")
            .contains("SMTP+delivery+failed")
    );
    assert!(!h.app.store.has_owner().expect("has_owner"));

    // Valid token + working SMTP sends the 6-digit OTP using the candidate SMTP config.
    let start_ok = post_form(
        &h,
        "/setup/start",
        None,
        &[
            ("setup_token", setup_token.as_str()),
            ("owner_email", "Boss@Example.com"),
            ("smtp_host", "127.0.0.1"),
            ("smtp_port", "1025"),
            ("smtp_from", "noreply@example.com"),
            ("smtp_tls", "none"),
        ],
    )
    .await;
    assert_eq!(start_ok.status(), StatusCode::SEE_OTHER);
    let code = h
        .app
        .mailer
        .last_code("boss@example.com")
        .expect("setup OTP sent");
    let used_smtp = h.app.mailer.last_smtp().expect("smtp recorded");
    assert_eq!(used_smtp.host, "127.0.0.1");
    assert_eq!(used_smtp.port, 1025);
    assert_eq!(used_smtp.from, "noreply@example.com");
    // Still no owner persisted until OTP is verified.
    assert!(!h.app.store.has_owner().expect("still no owner"));

    // Wrong OTP is rejected.
    let wrong_code = if code == "000000" { "111111" } else { "000000" };
    let bad_otp = post_form(&h, "/setup/verify", None, &[("code", wrong_code)]).await;
    assert_eq!(bad_otp.status(), StatusCode::SEE_OTHER);
    assert!(!h.app.store.has_owner().expect("still no owner"));

    // Correct OTP persists owner + SMTP, exits setup mode, and signs the owner in.
    let verify_ok = post_form(&h, "/setup/verify", None, &[("code", code.as_str())]).await;
    assert_eq!(verify_ok.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie_header(&verify_ok).expect("owner session cookie");
    assert!(h.app.setup_token().is_none());
    assert!(h.app.store.has_owner().expect("owner created"));
    let owner = h
        .app
        .store
        .get_admin_user("boss@example.com")
        .expect("get owner")
        .expect("exists");
    assert_eq!(owner.role, AdminRole::Owner);
    assert!(
        h.app
            .store
            .get_admin_setting("smtp")
            .expect("smtp setting")
            .expect("saved")
            .contains("noreply@example.com")
    );

    // After setup, `/api/admin/state` reports `setup_mode: false` and owner session works.
    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .header("cookie", &cookie)
        .send()
        .await
        .expect("get /api/admin/state after")
        .json()
        .await
        .expect("state json");
    assert_eq!(state["setup_mode"], false);
    assert_eq!(state["user"]["email"], "boss@example.com");
    assert_eq!(state["user"]["role"], "owner");

    for path in ["/api/admin/users", "/api/admin/settings"] {
        let res = h
            .http
            .get(format!("{}{path}", h.base))
            .header("cookie", &cookie)
            .send()
            .await
            .expect("owner api");
        assert_eq!(res.status(), StatusCode::OK, "owner on {path}");
    }
}

#[tokio::test]
async fn rbac_enforces_owner_admin_and_member_permissions() {
    let h = start_admin(0).await;

    // Owner (`ops@example.com`) signs in and adds a `member` via `/users/add`.
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;
    let owner_users = h
        .http
        .get(format!("{}/users/", h.base))
        .header("cookie", &owner_cookie)
        .send()
        .await
        .expect("get /users");
    assert_eq!(owner_users.status(), StatusCode::OK);

    let add_member = post_form(
        &h,
        "/users/add",
        Some(&owner_cookie),
        &[
            ("csrf_token", owner_csrf.as_str()),
            ("email", "viewer@example.com"),
            ("role", "member"),
        ],
    )
    .await;
    assert_eq!(add_member.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        h.app
            .store
            .get_admin_user("viewer@example.com")
            .expect("get")
            .expect("exists")
            .role,
        AdminRole::Member
    );

    // Owner cannot remove or demote themselves when they are the last owner.
    let del_last = post_form(
        &h,
        "/users/delete",
        Some(&owner_cookie),
        &[
            ("csrf_token", owner_csrf.as_str()),
            ("email", "ops@example.com"),
        ],
    )
    .await;
    assert_eq!(del_last.status(), StatusCode::SEE_OTHER);
    assert!(
        del_last
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("str")
            .contains("last+remaining+owner")
    );
    assert!(h.app.store.has_owner().expect("still has owner"));

    // Owner can update SMTP settings via `/settings/smtp`.
    let update_smtp = post_form(
        &h,
        "/settings/smtp",
        Some(&owner_cookie),
        &[
            ("csrf_token", owner_csrf.as_str()),
            ("smtp_host", "mail.internal"),
            ("smtp_port", "2525"),
            ("smtp_from", "deploy@internal.example"),
            ("smtp_tls", "none"),
        ],
    )
    .await;
    assert_eq!(update_smtp.status(), StatusCode::SEE_OTHER);
    assert!(
        h.app
            .store
            .get_admin_setting("smtp")
            .expect("get")
            .expect("exists")
            .contains("mail.internal")
    );

    // Seed a queued deploy and a succeeded deploy to test cancel/rollback permissions.
    let queued_id = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v2.0.0",
            issuer: "github",
            subject: Some("repo:owner/app"),
            claims: &json!({}),
            requested_at: 100,
        })
        .expect("queued");
    let ok_id = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v1.0.0",
            issuer: "github",
            subject: Some("repo:owner/app"),
            claims: &json!({}),
            requested_at: 90,
        })
        .expect("ok");
    h.app
        .store
        .set_digest(ok_id, &digest_for("v1.0.0"))
        .expect("digest");
    h.app.store.finish(ok_id, None, 95).expect("finish");

    // `member` (`viewer@example.com`): can view `/` and `/passkeys`, denied (403) on cancel, rollback, `/users`, `/settings`.
    let (member_cookie, member_csrf) = login_with_otp(&h, "viewer@example.com").await;
    let member_dash = h
        .http
        .get(format!("{}/", h.base))
        .header("cookie", &member_cookie)
        .send()
        .await
        .expect("member dash");
    assert_eq!(member_dash.status(), StatusCode::OK);
    let member_dash = h
        .http
        .get(format!("{}/api/admin/dashboard", h.base))
        .header("cookie", &member_cookie)
        .send()
        .await
        .expect("member dash");
    assert_eq!(member_dash.status(), StatusCode::OK);

    for path in ["/api/admin/users", "/api/admin/settings"] {
        let res = h
            .http
            .get(format!("{}{path}", h.base))
            .header("cookie", &member_cookie)
            .send()
            .await
            .expect("get restricted route");
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "member on {path}");
    }
    let member_cancel = post_form(
        &h,
        &format!("/deploys/{queued_id}/cancel"),
        Some(&member_cookie),
        &[("csrf_token", member_csrf.as_str())],
    )
    .await;
    assert_eq!(member_cancel.status(), StatusCode::FORBIDDEN);
    let member_rollback = post_form(
        &h,
        &format!("/deploys/{ok_id}/rollback"),
        Some(&member_cookie),
        &[("csrf_token", member_csrf.as_str())],
    )
    .await;
    assert_eq!(member_rollback.status(), StatusCode::FORBIDDEN);

    // `admin` (`second@example.com`): can cancel & rollback, denied (403) on `/api/admin/settings`.
    let (admin_cookie, admin_csrf) = login_with_otp(&h, "second@example.com").await;
    let admin_dash = h
        .http
        .get(format!("{}/api/admin/dashboard", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("admin dash");
    assert_eq!(admin_dash.status(), StatusCode::OK);

    let admin_settings = h
        .http
        .get(format!("{}/api/admin/settings", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("admin on settings");
    assert_eq!(admin_settings.status(), StatusCode::FORBIDDEN);
    let admin_cancel = post_form(
        &h,
        &format!("/deploys/{queued_id}/cancel"),
        Some(&admin_cookie),
        &[("csrf_token", admin_csrf.as_str())],
    )
    .await;
    assert_eq!(admin_cancel.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        h.app
            .store
            .get(queued_id)
            .expect("get")
            .expect("exists")
            .status,
        Status::Canceled
    );
}

#[tokio::test]
async fn dashboard_filtering_and_deploy_detail_page() {
    let h = start_admin(0).await;
    h.app
        .store
        .upsert_admin_user(
            "viewer@example.com",
            AdminRole::Member,
            Some("ops@example.com"),
            1,
        )
        .expect("seed member");

    let ok_id = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v1.2.3",
            issuer: "github",
            subject: Some("repo:owner/app"),
            claims: &json!({}),
            requested_at: 100,
        })
        .expect("ok deploy");
    let ok_digest = digest_for("v1.2.3");
    h.app.store.set_digest(ok_id, &ok_digest).expect("digest");
    h.app.store.finish(ok_id, None, 115).expect("finish");

    let fail_id = h
        .app
        .store
        .create_deploy(&NewDeploy {
            project: "app",
            environment: "production",
            version: "v1.2.4",
            issuer: "github",
            subject: Some("repo:owner/app"),
            claims: &json!({}),
            requested_at: 200,
        })
        .expect("fail deploy");
    h.app
        .store
        .finish(fail_id, Some("cosign mismatch"), 205)
        .expect("fail");

    // Admin filters dashboard by status=failed: only v1.2.4 appears.
    let (admin_cookie, _) = login_with_otp(&h, "second@example.com").await;
    let filtered: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/dashboard?status=failed", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("get filtered")
        .json()
        .await
        .expect("filtered json");
    let deploys = filtered["deploys"].as_array().expect("deploys array");
    assert_eq!(deploys.len(), 1);
    assert_eq!(deploys[0]["version"], "v1.2.4");

    // Admin views deploy detail: sees full digest and can_rollback: true.
    let detail_admin: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/deploys/{ok_id}", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("detail admin")
        .json()
        .await
        .expect("detail admin json");
    assert_eq!(detail_admin["deploy"]["digest"], ok_digest);
    assert_eq!(detail_admin["can_rollback"], true);

    // Member views deploy detail: sees full digest, can_rollback: false.
    let (member_cookie, _) = login_with_otp(&h, "viewer@example.com").await;
    let detail_member: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/deploys/{ok_id}", h.base))
        .header("cookie", &member_cookie)
        .send()
        .await
        .expect("detail member")
        .json()
        .await
        .expect("detail member json");
    assert_eq!(detail_member["deploy"]["digest"], ok_digest);
    assert_eq!(detail_member["can_rollback"], false);

    // Unknown deploy ID returns 404.
    let missing = h
        .http
        .get(format!("{}/api/admin/deploys/999999", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("missing");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Styleguide route (canonical trailing-slash URL) serves the embedded SPA shell.
    let sg = h
        .http
        .get(format!("{}/styleguide/", h.base))
        .send()
        .await
        .expect("styleguide");
    assert_eq!(sg.status(), StatusCode::OK);
    let sg_html = sg.text().await.expect("body");
    assert!(sg_html.contains("<div id=\"app\"></div>"));
}

#[tokio::test]
async fn rate_limiting_protects_setup_otp_and_webhook_endpoints() {
    use deployer::RateLimits;

    let tight_limits = RateLimits {
        setup_start: (2, Duration::from_secs(60)),
        otp_request_per_email: (2, Duration::from_secs(60)),
        github_webhook: (2, Duration::from_secs(60)),
        ..RateLimits::default()
    };

    // 1. Setup mode rate limit
    let app = Arc::new(
        App::<AdminFakes>::new(
            Config::from_yaml(CONFIG_WITH_ADMIN).expect("config"),
            Fetcher,
            CountingResolver::default(),
            RecordingVerifier::default(),
            RecordingRunner::default(),
            FakeMailer::default(),
            NoopReporter,
            NoopNotifier,
            Store::open_in_memory().expect("store"),
        )
        .expect("app")
        .with_rate_limits(tight_limits)
        .with_github_webhook_secret(b"test-secret".to_vec()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(axum::serve(listener, router(Arc::clone(&app))).into_future());
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("client");
    let h = AdminHarness {
        base: format!("http://{addr}"),
        http,
        app,
    };

    for _ in 0..2 {
        let res = post_form(
            &h,
            "/setup/start",
            None,
            &[
                ("setup_token", "bad"),
                ("owner_email", "a@example.com"),
                ("smtp_host", "127.0.0.1"),
                ("smtp_port", "1025"),
                ("smtp_from", "deployer@example.com"),
                ("smtp_tls", "none"),
            ],
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }
    let limited = post_form(
        &h,
        "/setup/start",
        None,
        &[
            ("setup_token", "bad"),
            ("owner_email", "a@example.com"),
            ("smtp_host", "127.0.0.1"),
            ("smtp_port", "1025"),
            ("smtp_from", "deployer@example.com"),
            ("smtp_tls", "none"),
        ],
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key("retry-after"));

    // 2. GitHub webhook rate limit
    for _ in 0..2 {
        let res = h
            .http
            .post(format!("{}/v1/webhooks/github", h.base))
            .body("{}")
            .send()
            .await
            .expect("webhook");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let wh_limited = h
        .http
        .post(format!("{}/v1/webhooks/github", h.base))
        .body("{}")
        .send()
        .await
        .expect("webhook");
    assert_eq!(wh_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(wh_limited.headers().contains_key("retry-after"));

    // 3. Per-email OTP request rate limit (independent per email)
    let store = Store::open_in_memory().expect("store");
    let smtp_json =
        r#"{"host":"smtp.example.com","port":587,"from":"deployer@example.com","tls":"starttls"}"#;
    store
        .complete_initial_setup("ops@example.com", smtp_json, 1)
        .expect("seed");
    let app2 = Arc::new(
        App::<AdminFakes>::new(
            Config::from_yaml(CONFIG_WITH_ADMIN).expect("config"),
            Fetcher,
            CountingResolver::default(),
            RecordingVerifier::default(),
            RecordingRunner::default(),
            FakeMailer::default(),
            NoopReporter,
            NoopNotifier,
            store,
        )
        .expect("app")
        .with_rate_limits(tight_limits),
    );
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr2 = listener2.local_addr().expect("addr");
    tokio::spawn(axum::serve(listener2, router(Arc::clone(&app2))).into_future());
    let h2 = AdminHarness {
        base: format!("http://{addr2}"),
        http: reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .expect("client"),
        app: app2,
    };

    for _ in 0..2 {
        let res = post_form(
            &h2,
            "/auth/otp/request",
            None,
            &[("email", "ops@example.com")],
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }
    let otp_limited = post_form(
        &h2,
        "/auth/otp/request",
        None,
        &[("email", "ops@example.com")],
    )
    .await;
    assert_eq!(otp_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(otp_limited.headers().contains_key("retry-after"));

    // Another email address is not blocked by ops@example.com's bucket.
    let other_ok = post_form(
        &h2,
        "/auth/otp/request",
        None,
        &[("email", "other@example.com")],
    )
    .await;
    assert_eq!(other_ok.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn admin_json_api_lifecycle() {
    let h = start_admin_fresh().await;
    let setup_token = h.app.setup_token().expect("setup token");

    // 1. State reports setup_mode: true before commissioning.
    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .send()
        .await
        .expect("get state")
        .json()
        .await
        .expect("state json");
    assert_eq!(state["setup_mode"], true);
    assert!(state["user"].is_null());

    // Bad setup token is rejected with 403.
    let bad = h
        .http
        .post(format!("{}/api/admin/setup/start", h.base))
        .json(&serde_json::json!({
            "setup_token": "wrong",
            "owner_email": "owner@example.com",
            "smtp_host": "127.0.0.1",
            "smtp_port": 1025,
            "smtp_from": "deployer@example.com",
            "smtp_tls": "none"
        }))
        .send()
        .await
        .expect("bad setup start");
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);

    // Valid setup start sends verification OTP and reports pending_email.
    let start = h
        .http
        .post(format!("{}/api/admin/setup/start", h.base))
        .json(&serde_json::json!({
            "setup_token": setup_token,
            "owner_email": "owner@example.com",
            "smtp_host": "127.0.0.1",
            "smtp_port": 1025,
            "smtp_from": "deployer@example.com",
            "smtp_tls": "none"
        }))
        .send()
        .await
        .expect("setup start");
    assert_eq!(start.status(), StatusCode::OK);
    let code = h
        .app
        .mailer
        .last_code("owner@example.com")
        .expect("setup otp");

    // Bad code returns 401; valid code completes setup and sets session cookie.
    let bad_ver = h
        .http
        .post(format!("{}/api/admin/setup/verify", h.base))
        .json(&serde_json::json!({ "code": "000000" }))
        .send()
        .await
        .expect("bad setup verify");
    assert_eq!(bad_ver.status(), StatusCode::UNAUTHORIZED);

    let ok_ver = h
        .http
        .post(format!("{}/api/admin/setup/verify", h.base))
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .expect("setup verify");
    assert_eq!(ok_ver.status(), StatusCode::OK);
    let cookie = extract_cookie_header(&ok_ver).expect("session cookie");

    // 2. Authenticated state returns user + csrf_token.
    let state: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/state", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("authed state")
        .json()
        .await
        .expect("authed state json");
    assert_eq!(state["setup_mode"], false);
    assert_eq!(state["user"]["email"], "owner@example.com");
    assert_eq!(state["user"]["role"], "owner");
    let csrf = state["user"]["csrf_token"]
        .as_str()
        .expect("csrf_token")
        .to_owned();

    // 3. Dashboard returns environments, deploys, projects, env_names.
    let dash: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/dashboard", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("dashboard")
        .json()
        .await
        .expect("dashboard json");
    assert_eq!(dash["projects"], serde_json::json!(["app"]));
    assert_eq!(dash["env_names"], serde_json::json!(["production"]));

    // 4. Users CRUD requires X-CSRF-Token and protects last owner.
    let no_csrf = h
        .http
        .post(format!("{}/api/admin/users", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .json(&serde_json::json!({ "email": "dev@example.com", "role": "member" }))
        .send()
        .await
        .expect("add user without csrf");
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let add_user = h
        .http
        .post(format!("{}/api/admin/users", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .json(&serde_json::json!({ "email": "dev@example.com", "role": "member" }))
        .send()
        .await
        .expect("add user");
    assert_eq!(add_user.status(), StatusCode::OK);

    let promote = h
        .http
        .post(format!("{}/api/admin/users/role", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .json(&serde_json::json!({ "email": "dev@example.com", "role": "admin" }))
        .send()
        .await
        .expect("promote user");
    assert_eq!(promote.status(), StatusCode::OK);

    let delete_last_owner = h
        .http
        .post(format!("{}/api/admin/users/delete", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .json(&serde_json::json!({ "email": "owner@example.com" }))
        .send()
        .await
        .expect("delete last owner");
    assert_eq!(delete_last_owner.status(), StatusCode::CONFLICT);

    let delete_dev = h
        .http
        .post(format!("{}/api/admin/users/delete", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .json(&serde_json::json!({ "email": "dev@example.com" }))
        .send()
        .await
        .expect("delete dev");
    assert_eq!(delete_dev.status(), StatusCode::OK);

    // 5. Settings GET & POST.
    let settings: serde_json::Value = h
        .http
        .get(format!("{}/api/admin/settings", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("get settings")
        .json()
        .await
        .expect("settings json");
    assert_eq!(settings["smtp"]["host"], "127.0.0.1");

    let save_smtp = h
        .http
        .post(format!("{}/api/admin/settings/smtp", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .json(&serde_json::json!({
            "smtp_host": "smtp.internal",
            "smtp_port": 2525,
            "smtp_from": "ops@example.com",
            "smtp_tls": "none"
        }))
        .send()
        .await
        .expect("save smtp");
    assert_eq!(save_smtp.status(), StatusCode::OK);

    // 6. Logout clears session, then OTP login via JSON API signs back in.
    let out = h
        .http
        .post(format!("{}/api/admin/auth/logout", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .expect("logout");
    assert_eq!(out.status(), StatusCode::OK);

    let otp_req = h
        .http
        .post(format!("{}/api/admin/auth/otp/request", h.base))
        .json(&serde_json::json!({ "email": "owner@example.com" }))
        .send()
        .await
        .expect("otp request");
    assert_eq!(otp_req.status(), StatusCode::OK);
    let login_code = h
        .app
        .mailer
        .last_code("owner@example.com")
        .expect("login otp");

    let otp_ver = h
        .http
        .post(format!("{}/api/admin/auth/otp/verify", h.base))
        .json(&serde_json::json!({ "email": "owner@example.com", "code": login_code }))
        .send()
        .await
        .expect("otp verify");
    assert_eq!(otp_ver.status(), StatusCode::OK);
    assert!(extract_cookie_header(&otp_ver).is_some());
}

#[tokio::test]
async fn config_management_and_audit_log_records_actor_role_and_redacts_secrets() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Owner generates a dedicated ed25519 SSH keypair.
    let generated: serde_json::Value = h
        .http
        .post(format!("{}/api/admin/ssh-keys/generate", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&serde_json::json!({ "name": "prod-eu-test" }))
        .send()
        .await
        .expect("generate ssh key")
        .json()
        .await
        .expect("gen json");
    assert_eq!(generated["ok"], true);
    let pub_key = generated["key"]["public_key"].as_str().expect("public_key");
    assert!(pub_key.starts_with("ssh-ed25519 "));
    assert!(
        generated["key"]["authorized_keys_example"]
            .as_str()
            .expect("authorized_keys_example")
            .contains("restrict ssh-ed25519 ")
    );
    assert!(generated["key"].get("private_key_path").is_none());

    // 2. Owner creates an SSH target linked to that keypair.
    let tgt = h
        .http
        .post(format!("{}/api/admin/targets", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&serde_json::json!({
            "name": "eu-web",
            "kind": "ssh",
            "ssh_key_name": "prod-eu-test",
            "config": { "host": "10.0.0.10", "user": "deploy", "port": 22, "command": ["deploy-web"] }
        }))
        .send()
        .await
        .expect("save target");
    assert_eq!(tgt.status(), StatusCode::OK);

    // 3. Owner saves GitHub App + private registry with secrets.
    let gh_secret = "super-secret-webhook-value";
    let gh_pem = "-----BEGIN RSA PRIVATE KEY-----\nSECRETKEY\n-----END RSA PRIVATE KEY-----";
    let gh = h
        .http
        .post(format!("{}/api/admin/integrations/github", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&serde_json::json!({
            "app_id": 12345,
            "installation_id": 67890,
            "private_key_pem": gh_pem,
            "webhook_secret": gh_secret
        }))
        .send()
        .await
        .expect("save github");
    assert_eq!(gh.status(), StatusCode::OK);

    let reg_pass = "ghp_very_secret_registry_token";
    let reg = h
        .http
        .post(format!("{}/api/admin/integrations/registries", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&serde_json::json!({
            "registries": [{ "host": "ghcr.io", "username": "bot", "password": reg_pass }]
        }))
        .send()
        .await
        .expect("save registries");
    assert_eq!(reg.status(), StatusCode::OK);

    // GET /api/admin/integrations must never return stored secrets.
    let integ_text = h
        .http
        .get(format!("{}/api/admin/integrations", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get integrations")
        .text()
        .await
        .expect("integrations text");
    assert!(!integ_text.contains(gh_secret));
    assert!(!integ_text.contains("SECRETKEY"));
    assert!(!integ_text.contains(reg_pass));

    // 4. Owner creates a managed project.
    let proj = h
        .http
        .post(format!("{}/api/admin/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&serde_json::json!({
            "name": "web-api",
            "config": {
                "image": "ghcr.io/org/web-api",
                "environments": [{ "name": "production", "target": "eu-web", "trigger_sub": "repo:org/web-api:ref:refs/heads/main" }]
            }
        }))
        .send()
        .await
        .expect("save project");
    assert_eq!(proj.status(), StatusCode::OK);

    // 5. Revoke SSH keypair (cleans up temp key files on disk too).
    let del_key = h
        .http
        .post(format!("{}/api/admin/ssh-keys/prod-eu-test/delete", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("delete ssh key");
    assert_eq!(del_key.status(), StatusCode::OK);

    // 6. Audit log recorded every mutation with exact actor_email + actor_role, and zero secrets.
    let audit_resp = h
        .http
        .get(format!("{}/api/admin/audit", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get audit");
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_text = audit_resp.text().await.expect("audit text");
    assert!(!audit_text.contains(gh_secret));
    assert!(!audit_text.contains("SECRETKEY"));
    assert!(!audit_text.contains(reg_pass));

    let audit_json: serde_json::Value = serde_json::from_str(&audit_text).expect("audit json");
    let entries = audit_json["entries"].as_array().expect("entries array");
    let actions: Vec<&str> = entries
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for expected in [
        "ssh_key.generate",
        "target.upsert",
        "integration.github.update",
        "integration.registries.update",
        "project.upsert",
        "ssh_key.delete",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}; got {actions:?}"
        );
    }
    assert!(
        entries
            .iter()
            .all(|e| e["actor_email"] == "ops@example.com" && e["actor_role"] == "owner")
    );
}

#[tokio::test]
async fn manual_dispatch_enforces_rbac_validates_version_runs_pipeline_and_audits() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // Add a member user to verify RBAC blocks manual dispatch for members.
    let add_member = h
        .http
        .post(format!("{}/api/admin/users", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "email": "viewer@example.com", "role": "member" }))
        .send()
        .await
        .expect("add member");
    assert_eq!(add_member.status(), StatusCode::OK);
    let (member_cookie, member_csrf) = login_with_otp(&h, "viewer@example.com").await;

    // Member is forbidden.
    let forbidden = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &member_cookie)
        .header("x-csrf-token", &member_csrf)
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "v1.2.3"
        }))
        .send()
        .await
        .expect("member dispatch");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Invalid version -> 400.
    let bad_ver = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "latest"
        }))
        .send()
        .await
        .expect("bad version dispatch");
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    // Valid owner dispatch -> 200, queues & completes deploy, audited as deploy.dispatch.
    let ok = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "v2.4.0"
        }))
        .send()
        .await
        .expect("owner dispatch");
    assert_eq!(ok.status(), StatusCode::OK);
    let body: Value = ok.json().await.expect("dispatch json");
    let deploy_id = body["deploy_id"].as_i64().expect("deploy_id");

    for _ in 0..100 {
        let d = h.app.store.get(deploy_id).expect("get").expect("exists");
        if d.status == Status::Succeeded {
            assert_eq!(d.version, "v2.4.0");
            assert_eq!(d.issuer, "admin");
            assert_eq!(d.subject.as_deref(), Some("ops@example.com"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        h.app
            .store
            .get(deploy_id)
            .expect("get")
            .expect("row")
            .status,
        Status::Succeeded
    );

    let audit: Value = h
        .http
        .get(format!("{}/api/admin/audit", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit json");
    let dispatch_entry = audit["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|e| e["action"] == "deploy.dispatch")
        .expect("deploy.dispatch audit entry");
    assert_eq!(dispatch_entry["actor_email"], "ops@example.com");
    assert_eq!(dispatch_entry["actor_role"], "owner");
}

#[tokio::test]
async fn custom_hmac_webhook_manages_secrets_verifies_signatures_and_blocks_replays() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Before configuration, custom webhook returns 404.
    let not_configured = h
        .http
        .post(format!("{}/v1/webhooks/custom/app/production", h.base))
        .body("{}")
        .send()
        .await
        .expect("unconfigured");
    assert_eq!(not_configured.status(), StatusCode::NOT_FOUND);

    // 2. Owner creates a custom webhook trigger with auto-generated secret.
    let create: Value = h
        .http
        .post(format!("{}/api/admin/webhooks", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "project": "app", "environment": "production" }))
        .send()
        .await
        .expect("create webhook")
        .json()
        .await
        .expect("create json");
    assert_eq!(create["ok"], true);
    let secret = create["secret"]
        .as_str()
        .expect("generated secret")
        .to_owned();
    assert!(secret.len() >= 32);

    // 3. Listing webhooks never exposes the secret.
    let list_text = h
        .http
        .get(format!("{}/api/admin/webhooks", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("list webhooks")
        .text()
        .await
        .expect("list text");
    assert!(!list_text.contains(&secret));
    assert!(list_text.contains("/v1/webhooks/custom/app/production"));

    let url = format!("{}/v1/webhooks/custom/app/production", h.base);
    let payload =
        serde_json::to_vec(&json!({ "version": "v3.0.1", "actor": "ci-bot" })).expect("payload");
    let sig = format!(
        "sha256={}",
        deployer::hmac_sha256_hex(secret.as_bytes(), &payload)
    );

    // 4. Invalid signature -> 401.
    let bad_sig = h
        .http
        .post(&url)
        .header("x-deployer-signature-256", "sha256=deadbeef")
        .header("x-deployer-delivery", "deliv-1")
        .body(payload.clone())
        .send()
        .await
        .expect("bad sig");
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // 5. Missing delivery header -> 400.
    let no_deliv = h
        .http
        .post(&url)
        .header("x-deployer-signature-256", &sig)
        .body(payload.clone())
        .send()
        .await
        .expect("no delivery");
    assert_eq!(no_deliv.status(), StatusCode::BAD_REQUEST);

    // 6. Valid signature + delivery -> 202 Accepted and completes deploy.
    let accepted = h
        .http
        .post(&url)
        .header("x-deployer-signature-256", &sig)
        .header("x-deployer-delivery", "deliv-1")
        .body(payload.clone())
        .send()
        .await
        .expect("accepted");
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let acc_json: Value = accepted.json().await.expect("acc json");
    let deploy_id = acc_json["id"].as_i64().expect("deploy id");

    // 7. Replay of same delivery ID -> 409 Conflict.
    let replay = h
        .http
        .post(&url)
        .header("x-deployer-signature-256", &sig)
        .header("x-deployer-delivery", "deliv-1")
        .body(payload)
        .send()
        .await
        .expect("replay");
    assert_eq!(replay.status(), StatusCode::CONFLICT);

    // Wait for deploy to finish.
    for _ in 0..100 {
        if h.app
            .store
            .get(deploy_id)
            .expect("get")
            .expect("row")
            .status
            == Status::Succeeded
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = h.app.store.get(deploy_id).expect("get").expect("row");
    assert_eq!(row.status, Status::Succeeded);
    assert_eq!(row.issuer, "custom-webhook");
    assert_eq!(row.subject.as_deref(), Some("ci-bot"));

    // 8. Delete webhook -> 404 on subsequent deliveries, and audit log has zero secrets.
    let del = h
        .http
        .post(format!(
            "{}/api/admin/webhooks/app/production/delete",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("delete webhook");
    assert_eq!(del.status(), StatusCode::OK);

    let after_del = h
        .http
        .post(&url)
        .body("{}")
        .send()
        .await
        .expect("after del");
    assert_eq!(after_del.status(), StatusCode::NOT_FOUND);

    let audit_text = h
        .http
        .get(format!("{}/api/admin/audit", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("audit")
        .text()
        .await
        .expect("audit text");
    assert!(!audit_text.contains(&secret));
    assert!(audit_text.contains("webhook_trigger.upsert"));
    assert!(audit_text.contains("webhook_trigger.delete"));
}

#[tokio::test]
async fn ui_managed_deploy_target_and_github_secret_work_live_without_yaml_edits() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Create a target via UI API.
    let tgt = h
        .http
        .post(format!("{}/api/admin/targets", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "ui-runner",
            "kind": "script",
            "config": { "command": ["/usr/local/bin/deploy", "staging"] }
        }))
        .send()
        .await
        .expect("create target");
    assert_eq!(tgt.status(), StatusCode::OK);

    // 2. Create a 4-stage deploy via UI API (not present in YAML config).
    let proj = h
        .http
        .post(format!("{}/api/admin/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "ui-service",
            "config": {
                "default_environment": "staging",
                "triggers": [
                    { "kind": "manual" },
                    {
                        "kind": "github_release",
                        "github_repo": "acme/ui-service",
                        "creators": ["octocat"],
                        "ref_pattern": "^v\\d+\\.\\d+\\.\\d+$"
                    }
                ],
                "fetches": [
                    {
                        "source": "oci",
                        "image": "ghcr.io/acme/ui-service",
                        "version_pattern": "^v\\d+\\.\\d+\\.\\d+$",
                        "cosign": {
                            "identity": "https://github.com/acme/ui-service/.github/workflows/build.yml@refs/heads/main",
                            "issuer": "https://token.actions.githubusercontent.com"
                        }
                    }
                ],
                "transforms": [
                    { "type": "subdir", "path": "dist" },
                    { "type": "js", "script": "(f, c) => f", "timeout_ms": 1500 }
                ],
                "deliveries": [
                    { "environment": "staging", "target": "ui-runner" }
                ]
            }
        }))
        .send()
        .await
        .expect("create deploy");
    assert_eq!(proj.status(), StatusCode::OK);

    // 3. Save a GitHub webhook secret via UI API (YAML has no github section at all).
    let ui_gh_secret = "ui-managed-github-webhook-secret";
    let gh = h
        .http
        .post(format!("{}/api/admin/integrations/github", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "app_id": 100,
            "installation_id": 200,
            "webhook_secret": ui_gh_secret
        }))
        .send()
        .await
        .expect("save github");
    assert_eq!(gh.status(), StatusCode::OK);

    // 4. Manual dispatch for the brand-new UI-managed deploy succeeds immediately.
    let dispatch = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "ui-service",
            "environment": "staging",
            "version": "v1.0.0"
        }))
        .send()
        .await
        .expect("dispatch ui-service");
    assert_eq!(dispatch.status(), StatusCode::OK);
    let d_json: Value = dispatch.json().await.expect("dispatch json");
    let d_id = d_json["deploy_id"].as_i64().expect("deploy_id");
    for _ in 0..100 {
        if h.app.store.get(d_id).expect("get").expect("row").status == Status::Succeeded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        h.app.store.get(d_id).expect("get").expect("row").status,
        Status::Succeeded
    );
    {
        let jobs = h.app.runner.jobs.lock().expect("lock");
        let ran = jobs.iter().find(|j| j.deploy_id == d_id).expect("ran job");
        assert_eq!(ran.transforms.len(), 2);
        assert_eq!(
            ran.transforms[0],
            deployer::TransformStep::Subdir {
                path: "dist".into()
            }
        );
        assert_eq!(
            ran.transforms[1],
            deployer::TransformStep::Js {
                script: "(f, c) => f".into(),
                timeout_ms: Some(1500),
            }
        );
    }

    // 5. GitHub release webhook signed with UI-saved secret triggers ui-service immediately.
    let rel_body = serde_json::to_vec(&json!({
        "action": "published",
        "repository": { "full_name": "acme/ui-service" },
        "release": { "tag_name": "v1.1.0", "draft": false },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let sig = format!(
        "sha256={}",
        deployer::hmac_sha256_hex(ui_gh_secret.as_bytes(), &rel_body)
    );
    let wh = h
        .http
        .post(format!("{}/v1/webhooks/github", h.base))
        .header("x-github-event", "release")
        .header("x-github-delivery", "ui-rel-1")
        .header("x-hub-signature-256", sig)
        .body(rel_body)
        .send()
        .await
        .expect("github release webhook");
    assert_eq!(wh.status(), StatusCode::ACCEPTED);
    let wh_json: Value = wh.json().await.expect("wh json");
    let wh_id = wh_json["ids"][0].as_i64().expect("wh deploy id");
    for _ in 0..100 {
        if h.app.store.get(wh_id).expect("get").expect("row").status == Status::Succeeded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        h.app.store.get(wh_id).expect("get").expect("row").status,
        Status::Succeeded
    );

    // 6. GET /api/admin/projects keeps YAML and UI-managed lists cleanly separated.
    let plist: Value = h
        .http
        .get(format!("{}/api/admin/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("list projects")
        .json()
        .await
        .expect("plist json");
    let yaml_names: Vec<&str> = plist["yaml_projects"]
        .as_array()
        .expect("yaml")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(yaml_names, vec!["app"]);

    // 7. Deleting ui-service removes it from live runtime config.
    let del = h
        .http
        .post(format!("{}/api/admin/projects/ui-service/delete", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("delete ui-service");
    assert_eq!(del.status(), StatusCode::OK);

    let after_del = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "ui-service",
            "environment": "staging",
            "version": "v1.2.0"
        }))
        .send()
        .await
        .expect("dispatch after delete");
    assert_eq!(after_del.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_generated_ssh_keypair_pins_identity_file_on_dispatched_job() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Generate a dedicated ed25519 SSH keypair via UI API.
    let gen_res = h
        .http
        .post(format!("{}/api/admin/ssh-keys/generate", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "name": "ssh-pin-test" }))
        .send()
        .await
        .expect("generate ssh key");
    assert_eq!(gen_res.status(), StatusCode::OK);
    let stored_key = h
        .app
        .store
        .get_ssh_key("ssh-pin-test")
        .expect("get key")
        .expect("key exists");
    let expected_path = std::path::PathBuf::from(&stored_key.private_key_path);
    assert!(expected_path.is_absolute());

    // 2. Create an SSH target linked to that keypair.
    let tgt = h
        .http
        .post(format!("{}/api/admin/targets", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "ssh-prod",
            "kind": "ssh",
            "ssh_key_name": "ssh-pin-test",
            "config": { "host": "10.0.0.50", "user": "deploy", "port": 22, "command": ["deploy-app"] }
        }))
        .send()
        .await
        .expect("create ssh target");
    assert_eq!(tgt.status(), StatusCode::OK);

    // 3. Create a UI-managed deploy delivering to ssh-prod.
    let proj = h
        .http
        .post(format!("{}/api/admin/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "ssh-app",
            "config": {
                "default_environment": "production",
                "triggers": [{ "kind": "manual" }],
                "fetches": [{
                    "source": "oci",
                    "image": "ghcr.io/acme/ssh-app",
                    "version_pattern": "^v\\d+\\.\\d+\\.\\d+$"
                }],
                "transforms": [],
                "deliveries": [{ "environment": "production", "target": "ssh-prod" }]
            }
        }))
        .send()
        .await
        .expect("create ssh-app");
    assert_eq!(proj.status(), StatusCode::OK);

    // 4. Dispatch ssh-app and assert Job.ssh_identity_file equals the generated private key path.
    let dispatch: Value = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "ssh-app",
            "environment": "production",
            "version": "v1.0.0"
        }))
        .send()
        .await
        .expect("dispatch ssh-app")
        .json()
        .await
        .expect("dispatch json");
    let id = dispatch["deploy_id"].as_i64().expect("deploy_id");
    for _ in 0..100 {
        if h.app.store.get(id).expect("get").expect("row").status == Status::Succeeded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let jobs = h.app.runner.jobs.lock().expect("lock");
        let ran = jobs.iter().find(|j| j.deploy_id == id).expect("ran job");
        assert_eq!(ran.ssh_identity_file.as_ref(), Some(&expected_path));
    }

    // 5. Revoking the SSH key removes it from disk and clears ssh_identity_file in runtime.
    let del = h
        .http
        .post(format!("{}/api/admin/ssh-keys/ssh-pin-test/delete", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("revoke ssh key");
    assert_eq!(del.status(), StatusCode::OK);

    let dispatch2: Value = h
        .http
        .post(format!("{}/api/admin/deploys/dispatch", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "project": "ssh-app",
            "environment": "production",
            "version": "v1.0.1"
        }))
        .send()
        .await
        .expect("dispatch2")
        .json()
        .await
        .expect("dispatch2 json");
    let id2 = dispatch2["deploy_id"].as_i64().expect("deploy_id 2");
    for _ in 0..100 {
        if h.app.store.get(id2).expect("get").expect("row").status == Status::Succeeded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let jobs = h.app.runner.jobs.lock().expect("lock");
    let ran2 = jobs.iter().find(|j| j.deploy_id == id2).expect("ran job 2");
    assert_eq!(ran2.ssh_identity_file, None);
}

#[tokio::test]
async fn deploy_config_rejects_slugs_envs_and_patterns_the_runtime_cannot_use() {
    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    let base_config = || {
        json!({
            "default_environment": "production",
            "triggers": [{
                "kind": "github_release",
                "github_repo": "acme/web-api",
                "ref_pattern": "^v\\d+\\.\\d+\\.\\d+$"
            }],
            "fetches": [{
                "source": "oci",
                "image": "ghcr.io/acme/web-api",
                "version_pattern": "^v\\d+\\.\\d+\\.\\d+$"
            }],
            "deliveries": [{ "environment": "production", "target": "runner" }]
        })
    };
    let upsert = |name: &'static str, config: serde_json::Value| {
        let h = &h;
        let cookie = owner_cookie.clone();
        let csrf = owner_csrf.clone();
        async move {
            let res = h
                .http
                .post(format!("{}/api/admin/projects", h.base))
                .header(reqwest::header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .json(&json!({ "name": name, "config": config }))
                .send()
                .await
                .expect("upsert project");
            let status = res.status();
            let body: serde_json::Value = res.json().await.expect("json");
            (status, body)
        }
    };

    // Valid config is accepted.
    let (status, _) = upsert("web-api", base_config()).await;
    assert_eq!(status, StatusCode::OK);

    // Slug the runtime would skip (underscore, trailing dash).
    for bad in ["web_api", "web-"] {
        let (status, body) = upsert(bad, base_config()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(
            body["error"].as_str().unwrap_or("").contains("slug"),
            "{body}"
        );
    }

    // Trigger ref pattern: look-around (JS-only), unanchored, unbalanced.
    for bad in ["^v(?=1)\\d+$", "v\\d+", "^v(\\d+$"] {
        let mut cfg = base_config();
        cfg["triggers"][0]["ref_pattern"] = json!(bad);
        let (status, body) = upsert("web-api", cfg).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("Trigger 1:"),
            "{body}"
        );
    }

    // Manual trigger: who may dispatch is member, admin or owner.
    for (role, ok) in [
        ("member", true),
        ("admin", true),
        ("owner", true),
        ("root", false),
    ] {
        let mut cfg = base_config();
        cfg["triggers"]
            .as_array_mut()
            .expect("triggers")
            .push(json!({ "kind": "manual", "provider": "manual", "min_role": role }));
        let (status, body) = upsert("web-api", cfg).await;
        if ok {
            assert_eq!(status, StatusCode::OK, "{role}: {body}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{role}");
            assert!(
                body["error"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("Trigger 2:"),
                "{body}"
            );
        }
    }

    // Fetch version pattern.
    let mut cfg = base_config();
    cfg["fetches"][0]["version_pattern"] = json!("^v(?<!x)\\d+$");
    let (status, body) = upsert("web-api", cfg).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"].as_str().unwrap_or("").starts_with("Fetch 1:"),
        "{body}"
    );

    // Delivery environment name.
    let mut cfg = base_config();
    cfg["deliveries"][0]["environment"] = json!("Prod Env");
    let (status, _) = upsert("web-api", cfg).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Live pattern check uses the server's regex engine.
    let check = |pattern: &'static str, with_session: bool| {
        let h = &h;
        let cookie = owner_cookie.clone();
        let csrf = owner_csrf.clone();
        async move {
            let mut req = h
                .http
                .post(format!("{}/api/admin/patterns/check", h.base))
                .json(&json!({ "pattern": pattern }));
            if with_session {
                req = req
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf);
            }
            req.send().await.expect("pattern check")
        }
    };
    let ok: serde_json::Value = check("^v\\d+\\.\\d+$", true)
        .await
        .json()
        .await
        .expect("json");
    assert_eq!(ok["valid"], true);
    let bad: serde_json::Value = check("^v(?=1)\\d+$", true)
        .await
        .json()
        .await
        .expect("json");
    assert_eq!(bad["valid"], false);
    assert!(
        bad["error"]
            .as_str()
            .unwrap_or("")
            .contains("not a valid regex")
    );
    let unanchored: serde_json::Value = check("v\\d+", true).await.json().await.expect("json");
    assert_eq!(unanchored["valid"], false);
    assert!(
        unanchored["error"]
            .as_str()
            .unwrap_or("")
            .contains("anchored")
    );
    assert_eq!(check("^v$", false).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn spa_routes_serve_index_without_404() {
    let h = start_admin(0).await;

    // Only assert SPA routes when the embedded SPA bundle is compiled in
    // (detected by `/projects` being mounted, which is SPA-only).
    let probe = h
        .http
        .get(format!("{}/projects", h.base))
        .send()
        .await
        .expect("probe /projects");
    if probe.status() == StatusCode::NOT_FOUND {
        return;
    }

    let index = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    assert_eq!(index.status(), StatusCode::OK);

    for path in [
        "/setup",
        "/login",
        "/passkeys",
        "/deploys",
        "/deploys/1",
        "/projects",
        "/keys",
        "/targets",
        "/integrations",
        "/users",
        "/audit",
        "/settings",
        "/admin",
        "/account",
        "/styleguide",
    ] {
        // The canonical URL ends with a slash and serves the SPA.
        let resp = h
            .http
            .get(format!("{}{path}/", h.base))
            .send()
            .await
            .expect("get spa route");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "SPA route {path}/ should return 200 OK"
        );

        // The slash-less form permanently redirects to the canonical one.
        let resp = h
            .http
            .get(format!("{}{path}", h.base))
            .send()
            .await
            .expect("get slash-less spa route");
        assert_eq!(
            resp.status(),
            StatusCode::PERMANENT_REDIRECT,
            "{path} should redirect"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::LOCATION)
                .expect("location header"),
            format!("{path}/").as_str()
        );
    }

    // The query string survives the redirect.
    let resp = h
        .http
        .get(format!("{}/integrations?github=connected", h.base))
        .send()
        .await
        .expect("get with query");
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "/integrations/?github=connected"
    );
}

#[tokio::test]
async fn projects_list_includes_yaml_source_of_config_file() {
    let h = start_admin(0).await;
    let (cookie, _csrf) = login_with_otp(&h, "ops@example.com").await;
    let get_projects = || async {
        h.http
            .get(format!("{}/api/admin/projects", h.base))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("list projects")
            .json::<Value>()
            .await
            .expect("projects json")
    };

    // Without a recorded source there is no path and no YAML.
    let before = get_projects().await;
    assert!(before["config_file"].is_null());
    // What the GitHub Actions snippet needs: the audience UI-made OIDC
    // triggers expect, and the declared issuers.
    assert_eq!(before["oidc_audience"], "http://localhost:8080");
    assert_eq!(
        before["oidc_issuers"]["github"],
        "https://token.actions.githubusercontent.com"
    );
    assert!(before["yaml_projects"][0]["yaml"].is_null());

    // A file with a comment above the project: the YAML keeps it, as written.
    let dir = std::env::temp_dir().join(format!("deployer-src-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("config.yaml");
    let text = CONFIG_WITH_ADMIN.replace("projects:\n  app:", "projects:\n  # Main app.\n  app:");
    std::fs::write(&path, &text).expect("write config");
    h.app.load_config_source(&path);

    let after = get_projects().await;
    // Only the file name: never the absolute path on the server.
    assert_eq!(after["config_file"].as_str(), Some("config.yaml"));
    assert!(after.get("config_path").is_none());
    let yaml = after["yaml_projects"][0]["yaml"]
        .as_str()
        .expect("yaml text");
    assert!(
        yaml.starts_with("# Main app.\napp:\n  artifact:\n"),
        "{yaml}"
    );
    assert!(yaml.contains("image: ghcr.io/owner/app"), "{yaml}");
    assert!(!yaml.contains("issuers:"), "only the project block: {yaml}");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn messaging_notifications_validate_and_keep_secrets_on_resave() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;
    let post = |body: Value| {
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        let http = h.http.clone();
        let url = format!("{}/api/admin/integrations/notifications", h.base);
        async move {
            http.post(url)
                .header(reqwest::header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .expect("post notifications")
                .status()
        }
    };
    let list = || async {
        h.http
            .get(format!("{}/api/admin/integrations", h.base))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("list integrations")
            .json::<Value>()
            .await
            .expect("integrations json")["notifications"]
            .clone()
    };

    // Unknown kinds, Telegram without a token or with a bad chat are refused.
    for bad in [
        json!({ "name": "x", "kind": "whatsapp", "url": "https://example.com" }),
        json!({ "name": "x", "kind": "telegram", "chat_id": "-100123" }),
        json!({ "name": "x", "kind": "telegram", "secret": "1:abc", "chat_id": "my chat" }),
        json!({ "name": "x", "kind": "teams", "url": "ftp://example.com" }),
    ] {
        assert_eq!(
            post(json!({ "notifications": [bad] })).await,
            StatusCode::BAD_REQUEST
        );
    }

    let first = json!({ "notifications": [
        { "name": "ops-teams", "kind": "teams", "url": "https://example.logic.azure.com/wf" },
        { "name": "ops-tg", "kind": "telegram", "secret": "123:abc", "chat_id": "-100123" },
        { "name": "hook", "kind": "webhook", "url": "https://example.com/h", "secret": "s3cret" },
    ]});
    assert_eq!(post(first).await, StatusCode::OK);
    let saved = list().await;
    assert_eq!(saved.as_array().map(Vec::len), Some(3));
    assert_eq!(saved[1]["chat_id"], "-100123");
    assert_eq!(saved[1]["has_secret"], true);
    assert!(
        saved[1].get("secret").is_none(),
        "secrets are never returned"
    );

    // The UI re-posts what it listed (no secrets) plus a new channel.
    let mut again: Vec<Value> = saved.as_array().expect("array").clone();
    again.push(json!({ "name": "ops-discord", "kind": "discord", "url": "https://discord.com/api/webhooks/1/x" }));
    assert_eq!(
        post(json!({ "notifications": again })).await,
        StatusCode::OK
    );
    let saved = list().await;
    assert_eq!(saved.as_array().map(Vec::len), Some(4));
    assert_eq!(saved[1]["has_secret"], true, "Telegram token kept");
    assert_eq!(saved[2]["has_secret"], true, "webhook secret kept");
    assert_eq!(saved[3]["kind"], "discord");
}

#[tokio::test]
async fn spa_favicon_is_served_and_allowed_by_csp() {
    let h = start_admin(0).await;

    let index = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    let csp = index
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // Same-origin images only (the favicon); still no other source.
    assert!(csp.contains("img-src 'self';"), "CSP: {csp}");
    assert!(csp.contains("default-src 'none'"), "CSP: {csp}");

    // Without the embedded SPA bundle there is no favicon to check.
    let probe = h
        .http
        .get(format!("{}/projects", h.base))
        .send()
        .await
        .expect("probe /projects");
    if probe.status() == StatusCode::NOT_FOUND {
        return;
    }

    let html = index.text().await.expect("index body");
    let href = html
        .split("<link rel=\"icon\"")
        .nth(1)
        .and_then(|tail| tail.split("href=\"").nth(1))
        .and_then(|tail| tail.split('"').next())
        .expect("index links a favicon")
        .to_owned();
    assert!(href.starts_with("/assets/"), "favicon href: {href}");

    let icon = h
        .http
        .get(format!("{}{href}", h.base))
        .send()
        .await
        .expect("get favicon");
    assert_eq!(icon.status(), StatusCode::OK);
    assert_eq!(
        icon.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml")
    );
}

#[tokio::test]
async fn github_app_without_org_is_public_and_records_the_installed_account() {
    use axum::extract::Path as AxumPath;
    use axum::http::HeaderMap as AxumHeaders;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::Engine as _;

    let der = include_bytes!("../../core/oidc/tests/fixtures/test-only-rsa-a.der");
    let pem = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );

    // Mock GitHub: the manifest conversion hands out a real test key, and only
    // installation 777, asked with an App JWT, lives on the "acme-org" account.
    let mock_gh = Router::new()
        .route(
            "/app-manifests/{code}/conversions",
            post(move || {
                let pem = pem.clone();
                async move {
                    Json(json!({
                        "id": 77001,
                        "slug": "deployer-public",
                        "name": "Deployer (public)",
                        "html_url": "https://github.com/apps/deployer-public",
                        "pem": pem,
                        "webhook_secret": "whsec_public",
                        "owner": { "login": "octocat" }
                    }))
                }
            }),
        )
        .route(
            "/app/installations/{id}",
            get(
                |AxumPath(id): AxumPath<u64>, headers: AxumHeaders| async move {
                    let bearer = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.starts_with("Bearer ey"));
                    if id == 777 && bearer {
                        (
                            StatusCode::OK,
                            Json(json!({ "id": 777, "account": { "login": "acme-org" } })),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "Not Found" })),
                        )
                    }
                },
            ),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock github");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_gh).await;
    });
    let mock_api_base = format!("http://{mock_addr}");

    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    let manifest: Value = h
        .http
        .post(format!("{}/api/admin/integrations/github/manifest", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "org": "", "api_base": mock_api_base }))
        .send()
        .await
        .expect("manifest post")
        .json()
        .await
        .expect("manifest json");
    let action_url = manifest["action_url"].as_str().expect("action_url");
    assert!(
        action_url.starts_with("https://github.com/settings/apps/new?state="),
        "unexpected action_url: {action_url}"
    );
    let manifest_json: Value =
        serde_json::from_str(manifest["manifest"].as_str().expect("manifest str"))
            .expect("valid manifest json");
    // Public, so GitHub's install page offers every account the operator can use.
    assert_eq!(manifest_json["public"], true);
    let state = manifest["state"].as_str().expect("state");

    let cb = h
        .http
        .get(format!(
            "{}/admin/github/callback?code=pubcode1&state={state}",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("callback");
    assert_eq!(
        cb.headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "https://github.com/apps/deployer-public/installations/new"
    );

    let inst = h
        .http
        .get(format!(
            "{}/admin/github/install-callback?installation_id=777&setup_action=install",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("install callback");
    assert_eq!(
        inst.headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "/integrations/?github=connected"
    );

    let integ: Value = h
        .http
        .get(format!("{}/api/admin/integrations", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get integrations")
        .json()
        .await
        .expect("integrations json");
    let apps = integ["github_apps"].as_array().expect("github_apps array");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["installation_id"], 777);
    assert_eq!(apps[0]["owner_login"], "octocat");
    assert_eq!(apps[0]["account_login"], "acme-org");
    assert_eq!(apps[0]["connected"], true);
}

#[tokio::test]
async fn github_app_manifest_connect_install_and_disconnect_lifecycle() {
    use axum::extract::Path as AxumPath;
    use axum::routing::post;
    use axum::{Json, Router};

    // Local mock GitHub API server for manifest conversion.
    let mock_gh = Router::new().route(
        "/app-manifests/{code}/conversions",
        post(|AxumPath(code): AxumPath<String>| async move {
            if code == "secondcode456" {
                Json(json!({
                    "id": 99456,
                    "slug": "deployer-second-org",
                    "name": "Deployer second-org",
                    "html_url": "https://github.com/apps/deployer-second-org",
                    "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIBAg==\n-----END RSA PRIVATE KEY-----\n",
                    "webhook_secret": "whsec_manifest_secret_456",
                    "owner": { "login": "second-org" }
                }))
            } else {
                Json(json!({
                    "id": 99123,
                    "slug": "deployer-demo",
                    "name": "Deployer (demo)",
                    "html_url": "https://github.com/apps/deployer-demo",
                    "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIBAg==\n-----END RSA PRIVATE KEY-----\n",
                    "webhook_secret": "whsec_manifest_secret_123",
                    "owner": { "login": "octocat" }
                }))
            }
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock github");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_gh).await;
    });
    let mock_api_base = format!("http://{mock_addr}");

    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Start manifest flow.
    let manifest_res = h
        .http
        .post(format!("{}/api/admin/integrations/github/manifest", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "org": "my-org", "api_base": mock_api_base }))
        .send()
        .await
        .expect("manifest post");
    assert_eq!(manifest_res.status(), StatusCode::OK);
    let manifest_body: Value = manifest_res.json().await.expect("manifest json");
    let action_url = manifest_body["action_url"].as_str().expect("action_url");
    let state = manifest_body["state"].as_str().expect("state");
    assert!(
        action_url.starts_with("https://github.com/organizations/my-org/settings/apps/new?state="),
        "unexpected action_url: {action_url}"
    );
    let manifest_json: Value =
        serde_json::from_str(manifest_body["manifest"].as_str().expect("manifest str"))
            .expect("valid manifest json");
    assert_eq!(
        manifest_json["default_events"],
        json!(["push", "release", "deployment"])
    );
    // An App created inside an organization stays private to it.
    assert_eq!(manifest_json["public"], false);

    // 2. Callback with invalid state is rejected safely.
    let bad_cb = h
        .http
        .get(format!(
            "{}/admin/github/callback?code=tempcode123&state=wrongstate",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("bad callback");
    assert_eq!(bad_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        bad_cb
            .headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "/integrations/?github_error=invalid_state"
    );

    // 3. Callback with valid state exchanges code and redirects to GitHub App install URL.
    let ok_cb = h
        .http
        .get(format!(
            "{}/admin/github/callback?code=tempcode123&state={state}",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("ok callback");
    assert_eq!(ok_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        ok_cb
            .headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "https://github.com/apps/deployer-demo/installations/new"
    );

    // 4. Install callback records installation_id and redirects back to /integrations.
    let inst_cb = h
        .http
        .get(format!(
            "{}/admin/github/install-callback?installation_id=4242&setup_action=install",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("install callback");
    assert_eq!(inst_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        inst_cb
            .headers()
            .get(reqwest::header::LOCATION)
            .expect("location header"),
        "/integrations/?github=connected"
    );

    // 5. Connect a second organization App alongside the first.
    let manifest2_res = h
        .http
        .post(format!("{}/api/admin/integrations/github/manifest", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "org": "second-org", "api_base": mock_api_base }))
        .send()
        .await
        .expect("manifest2 post");
    assert_eq!(manifest2_res.status(), StatusCode::OK);
    let manifest2_body: Value = manifest2_res.json().await.expect("manifest2 json");
    let state2 = manifest2_body["state"].as_str().expect("state2");
    let ok_cb2 = h
        .http
        .get(format!(
            "{}/admin/github/callback?code=secondcode456&state={state2}",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("ok callback 2");
    assert_eq!(ok_cb2.status(), StatusCode::SEE_OTHER);
    let inst_cb2 = h
        .http
        .get(format!(
            "{}/admin/github/install-callback?installation_id=5353&setup_action=install",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("install callback 2");
    assert_eq!(inst_cb2.status(), StatusCode::SEE_OTHER);

    // 6. Integrations GET reports both connected GitHub Apps with redacted secrets.
    let integ: Value = h
        .http
        .get(format!("{}/api/admin/integrations", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get integrations")
        .json()
        .await
        .expect("integrations json");
    assert_eq!(integ["github"]["connected"], true);
    assert_eq!(integ["github"]["app_id"], 99123);
    assert_eq!(integ["github"]["installation_id"], 4242);
    assert_eq!(integ["github"]["app_slug"], "deployer-demo");
    assert_eq!(integ["github"]["has_private_key"], true);
    assert_eq!(integ["github"]["has_webhook_secret"], true);
    let apps = integ["github_apps"].as_array().expect("github_apps array");
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[1]["app_id"], 99456);
    assert_eq!(apps[1]["installation_id"], 5353);
    assert_eq!(apps[1]["connected"], true);

    // 7. Disconnect only the first App; the second remains connected.
    let disc1 = h
        .http
        .post(format!(
            "{}/api/admin/integrations/github/disconnect",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "app_id": 99123 }))
        .send()
        .await
        .expect("disconnect first");
    assert_eq!(disc1.status(), StatusCode::OK);

    let integ_mid: Value = h
        .http
        .get(format!("{}/api/admin/integrations", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get integrations mid")
        .json()
        .await
        .expect("integrations mid json");
    let mid_apps = integ_mid["github_apps"]
        .as_array()
        .expect("github_apps mid");
    assert_eq!(mid_apps.len(), 1);
    assert_eq!(mid_apps[0]["app_id"], 99456);

    // 8. Disconnect all clears GitHub App integration cleanly.
    let disc = h
        .http
        .post(format!(
            "{}/api/admin/integrations/github/disconnect",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("disconnect");
    assert_eq!(disc.status(), StatusCode::OK);

    let repos_after: Value = h
        .http
        .get(format!("{}/api/admin/integrations/github/repos", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("repos after disconnect")
        .json()
        .await
        .expect("repos json");
    assert_eq!(repos_after["connected"], false);
    assert_eq!(repos_after["repos"], json!([]));
}

#[tokio::test]
async fn gitlab_integration_projects_branches_webhook_and_dispatch() {
    use axum::routing::{get, post};
    use axum::{Json, Router};

    // Local mock GitLab REST API v4 + OAuth 2.0 server.
    let mock_gl = Router::new()
        .route(
            "/oauth/token",
            post(|| async {
                Json(json!({
                    "access_token": "gl-oauth-token-xyz",
                    "refresh_token": "gl-refresh-token-xyz",
                    "expires_in": 7200
                }))
            }),
        )
        .route(
            "/api/v4/user",
            get(|| async { Json(json!({ "username": "alice" })) }),
        )
        .route(
            "/api/v4/projects",
            get(|| async {
                Json(json!([
                    {
                        "id": 101,
                        "path_with_namespace": "acme/web-app",
                        "default_branch": "main",
                        "visibility": "private"
                    }
                ]))
            }),
        )
        .route(
            "/api/v4/projects/{id}/repository/branches",
            get(|| async { Json(json!([{ "name": "main" }, { "name": "release" }])) }),
        )
        .route(
            "/api/v4/projects/{id}/hooks",
            post(|| async { Json(json!({ "id": 777 })) }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gitlab");
    let mock_addr = mock_listener.local_addr().expect("mock gl addr");
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_gl).await;
    });
    let mock_base = format!("http://{mock_addr}");

    let h = start_admin(0).await;
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;

    // 1. Save a GitLab connection (auto-generates webhook_secret).
    let save_res: Value = h
        .http
        .post(format!("{}/api/admin/integrations/gitlab", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "Corp GitLab",
            "base_url": mock_base,
            "access_token": "glpat-test-token-123"
        }))
        .send()
        .await
        .expect("save gitlab")
        .json()
        .await
        .expect("save gitlab json");
    assert_eq!(save_res["ok"], true);
    let gl_id = save_res["id"].as_str().expect("gitlab id").to_owned();
    let gl_secret = save_res["webhook_secret"]
        .as_str()
        .expect("generated webhook secret")
        .to_owned();
    assert!(!gl_secret.is_empty());

    // 2. Discover projects and branches through Deployer's admin API.
    let projs: Value = h
        .http
        .get(format!("{}/api/admin/integrations/gitlab/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("list gitlab projects")
        .json()
        .await
        .expect("projects json");
    assert_eq!(projs["connected"], true);
    assert_eq!(projs["projects"][0]["path_with_namespace"], "acme/web-app");

    let branches: Value = h
        .http
        .get(format!(
            "{}/api/admin/integrations/gitlab/branches?project=acme/web-app",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("list gitlab branches")
        .json()
        .await
        .expect("branches json");
    assert_eq!(branches["branches"], json!(["main", "release"]));

    // 3. 1-click webhook registration on GitLab.
    let reg_res: Value = h
        .http
        .post(format!(
            "{}/api/admin/integrations/gitlab/register-webhook",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "project": "acme/web-app" }))
        .send()
        .await
        .expect("register gitlab webhook")
        .json()
        .await
        .expect("register json");
    assert_eq!(reg_res["ok"], true);
    assert_eq!(reg_res["hook_id"], 777);

    // 4. Create a UI-managed target + deploy with a gitlab_release trigger.
    let tgt = h
        .http
        .post(format!("{}/api/admin/targets", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "gl-echo",
            "kind": "script",
            "config": { "command": ["/bin/echo", "ok"] }
        }))
        .send()
        .await
        .expect("create target");
    assert_eq!(tgt.status(), StatusCode::OK);

    let proj = h
        .http
        .post(format!("{}/api/admin/projects", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "gl-app",
            "config": {
                "default_environment": "production",
                "triggers": [{
                    "kind": "gitlab_release",
                    "gitlab_project": "acme/web-app",
                    "ref_pattern": "^v\\d+\\.\\d+\\.\\d+$"
                }],
                "fetches": [{
                    "source": "oci",
                    "image": "registry.gitlab.com/acme/web-app",
                    "version_pattern": "^v\\d+\\.\\d+\\.\\d+$"
                }],
                "deliveries": [{ "environment": "production", "target": "gl-echo" }]
            }
        }))
        .send()
        .await
        .expect("create gl project");
    assert_eq!(proj.status(), StatusCode::OK);

    // 5. Inbound GitLab webhook rejects bad token with 401 and dispatches on valid token.
    let release_payload = json!({
        "object_kind": "release",
        "action": "create",
        "tag": "v2.1.0",
        "project": { "path_with_namespace": "acme/web-app" },
        "commit": { "id": "abcdef1234567890" },
        "user_username": "alice"
    });
    let bad_wh = h
        .http
        .post(format!("{}/v1/webhooks/gitlab", h.base))
        .header("x-gitlab-token", "wrong-token")
        .json(&release_payload)
        .send()
        .await
        .expect("bad gitlab webhook");
    assert_eq!(bad_wh.status(), StatusCode::UNAUTHORIZED);

    let ok_wh = h
        .http
        .post(format!("{}/v1/webhooks/gitlab", h.base))
        .header("x-gitlab-token", &gl_secret)
        .json(&release_payload)
        .send()
        .await
        .expect("ok gitlab webhook");
    assert_eq!(ok_wh.status(), StatusCode::ACCEPTED);
    let ok_body: Value = ok_wh.json().await.expect("ok webhook json");
    let deploy_id = ok_body["deploys"][0]
        .as_i64()
        .expect("dispatched deploy id");

    for _ in 0..100 {
        if h.app
            .store
            .get(deploy_id)
            .expect("get")
            .expect("row")
            .status
            == Status::Succeeded
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        h.app
            .store
            .get(deploy_id)
            .expect("get")
            .expect("row")
            .status,
        Status::Succeeded
    );

    // 6. Connect a second GitLab account via OAuth 2.0 flow.
    let oauth_start: Value = h
        .http
        .post(format!(
            "{}/api/admin/integrations/gitlab/oauth/start",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({
            "name": "GitLab",
            "base_url": mock_base,
            "client_id": "gl-app-id-123",
            "client_secret": "gloas-secret-456"
        }))
        .send()
        .await
        .expect("oauth start")
        .json()
        .await
        .expect("oauth start json");
    let gl_state = oauth_start["state"].as_str().expect("gl oauth state");
    assert!(
        oauth_start["authorize_url"]
            .as_str()
            .expect("authorize_url")
            .contains("/oauth/authorize?")
    );
    let oauth_cb = h
        .http
        .get(format!(
            "{}/admin/gitlab/callback?code=oauthcode789&state={gl_state}",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("gitlab oauth callback");
    assert_eq!(oauth_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        oauth_cb
            .headers()
            .get(reqwest::header::LOCATION)
            .expect("location"),
        "/integrations/?gitlab=connected"
    );

    let integ: Value = h
        .http
        .get(format!("{}/api/admin/integrations", h.base))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .send()
        .await
        .expect("get integrations")
        .json()
        .await
        .expect("integrations json");
    let gl_conns = integ["gitlab_connections"]
        .as_array()
        .expect("gitlab_connections");
    assert_eq!(gl_conns.len(), 2);
    assert_eq!(gl_conns[1]["auth_kind"], "oauth");
    assert_eq!(gl_conns[1]["username"], "alice");
    let oauth_apps = integ["gitlab_oauth_apps"]
        .as_array()
        .expect("gitlab_oauth_apps");
    assert_eq!(oauth_apps.len(), 1);
    assert_eq!(oauth_apps[0]["client_id"], "gl-app-id-123");

    // 7. Subsequent OAuth connect on the same instance works in 1 click without re-entering credentials.
    let quick_oauth: Value = h
        .http
        .post(format!(
            "{}/api/admin/integrations/gitlab/oauth/start",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "base_url": mock_base }))
        .send()
        .await
        .expect("quick oauth start")
        .json()
        .await
        .expect("quick oauth json");
    assert!(
        quick_oauth["authorize_url"]
            .as_str()
            .expect("quick authorize_url")
            .contains("client_id=gl-app-id-123")
    );

    // 8. Delete GitLab connection and saved OAuth App cleanly.
    let del_oauth = h
        .http
        .post(format!(
            "{}/api/admin/integrations/gitlab/oauth/delete",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .json(&json!({ "base_url": mock_base }))
        .send()
        .await
        .expect("delete oauth app");
    assert_eq!(del_oauth.status(), StatusCode::OK);

    let del = h
        .http
        .post(format!(
            "{}/api/admin/integrations/gitlab/{gl_id}/delete",
            h.base
        ))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .header("x-csrf-token", &owner_csrf)
        .send()
        .await
        .expect("delete gitlab");
    assert_eq!(del.status(), StatusCode::OK);
}

/// A managed target lives as long as a deploy uses it: dropping it from the
/// last deploy that delivers to it, or deleting that deploy, deletes it.
#[tokio::test]
async fn managed_targets_no_deploy_uses_are_deleted() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;

    let post = |path: &str, body: Value| {
        h.http
            .post(format!("{}{path}", h.base))
            .header(reqwest::header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .json(&body)
            .send()
    };
    for name in ["shared-runner", "only-a", "only-b"] {
        let r = post(
            "/api/admin/targets",
            json!({ "name": name, "kind": "script", "config": { "command": ["/bin/true"] } }),
        )
        .await
        .expect("create target");
        assert_eq!(r.status(), StatusCode::OK);
    }
    let deploy = |targets: &[&str]| {
        json!({
            "default_environment": "staging",
            "triggers": [{ "kind": "manual" }],
            "fetches": [{ "source": "oci", "image": "ghcr.io/acme/app" }],
            "deliveries": targets
                .iter()
                .map(|t| json!({ "environment": "staging", "target": t }))
                .collect::<Vec<_>>(),
        })
    };
    for (name, targets) in [
        ("app-a", ["shared-runner", "only-a"]),
        ("app-b", ["shared-runner", "only-b"]),
    ] {
        let r = post(
            "/api/admin/projects",
            json!({ "name": name, "config": deploy(&targets) }),
        )
        .await
        .expect("create deploy");
        assert_eq!(r.status(), StatusCode::OK);
    }
    let names = || {
        let mut n: Vec<String> = h
            .app
            .store
            .list_managed_targets()
            .expect("list")
            .into_iter()
            .map(|t| t.name)
            .collect();
        n.sort();
        n
    };

    // app-a drops both targets: only-a goes, shared-runner stays for app-b.
    let r = post(
        "/api/admin/projects",
        json!({ "name": "app-a", "config": deploy(&[]) }),
    )
    .await
    .expect("update deploy");
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(names(), ["only-b", "shared-runner"]);

    // Deleting app-b leaves nothing that uses its targets.
    let r = post("/api/admin/projects/app-b/delete", json!({}))
        .await
        .expect("delete deploy");
    assert_eq!(r.status(), StatusCode::OK);
    assert!(names().is_empty(), "left: {:?}", names());
}

/// Keys → Secrets: values are write-only, references must exist, a secret in
/// use cannot be deleted, and no value reaches the audit log.
#[tokio::test]
async fn managed_secrets_are_write_only_and_guarded_while_in_use() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;
    let post = |path: &str, body: Value| {
        h.http
            .post(format!("{}{path}", h.base))
            .header(reqwest::header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .json(&body)
            .send()
    };
    let get = |path: &str| {
        h.http
            .get(format!("{}{path}", h.base))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
    };
    let value = "tok-very-secret-123";

    // Line breaks could inject headers: refused.
    let r = post(
        "/api/admin/secrets",
        json!({ "name": "artifact-token", "value": "a\r\nX-Evil: 1" }),
    )
    .await
    .expect("bad value");
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = post(
        "/api/admin/secrets",
        json!({ "name": "artifact-token", "value": value }),
    )
    .await
    .expect("create secret");
    assert_eq!(r.status(), StatusCode::OK);

    let listed = get("/api/admin/secrets")
        .await
        .expect("list")
        .text()
        .await
        .expect("text");
    assert!(listed.contains("artifact-token"));
    assert!(!listed.contains(value), "the value must never be listed");

    // References to unknown secrets are refused.
    let r = post(
        "/api/admin/targets",
        json!({ "name": "hook", "kind": "webhook", "config": { "url": "https://hooks.example.com/d", "secret_ref": "nope" } }),
    )
    .await
    .expect("target");
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = post(
        "/api/admin/targets",
        json!({ "name": "hook", "kind": "webhook", "config": { "url": "https://hooks.example.com/d", "secret_ref": "artifact-token" } }),
    )
    .await
    .expect("target");
    assert_eq!(r.status(), StatusCode::OK);
    let deploy = |secret: &str| {
        json!({
            "name": "site",
            "config": {
                "default_environment": "production",
                "triggers": [{ "kind": "manual" }],
                "fetches": [{ "source": "https", "url": "https://dl.example.com/site.tgz", "auth_secret": secret }],
                "deliveries": [{ "environment": "production", "target": "hook" }],
            }
        })
    };
    let r = post("/api/admin/projects", deploy("nope"))
        .await
        .expect("deploy");
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = post("/api/admin/projects", deploy("artifact-token"))
        .await
        .expect("deploy");
    assert_eq!(r.status(), StatusCode::OK);

    let listed: Value = get("/api/admin/secrets")
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    let used_by = listed["secrets"][0]["used_by"].as_array().expect("used_by");
    assert_eq!(used_by.len(), 2, "{listed}");

    // In use: deleting is refused.
    let r = post("/api/admin/secrets/artifact-token/delete", json!({}))
        .await
        .expect("delete");
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // Replacing the value keeps the references; deleting the deploy (which
    // also deletes its target) frees the secret.
    let r = post(
        "/api/admin/secrets",
        json!({ "name": "artifact-token", "value": "tok-2" }),
    )
    .await
    .expect("replace");
    assert_eq!(r.status(), StatusCode::OK);
    let r = post("/api/admin/projects/site/delete", json!({}))
        .await
        .expect("delete deploy");
    assert_eq!(r.status(), StatusCode::OK);
    let r = post("/api/admin/secrets/artifact-token/delete", json!({}))
        .await
        .expect("delete");
    assert_eq!(r.status(), StatusCode::OK);

    let audit = get("/api/admin/audit")
        .await
        .expect("audit")
        .text()
        .await
        .expect("text");
    assert!(audit.contains("secret.upsert") && audit.contains("secret.delete"));
    assert!(!audit.contains(value) && !audit.contains("tok-2"));
}

/// Passkey sign-in without an email: the start names no account and lists no
/// credentials; a bogus answer is refused without saying whose it would be.
#[tokio::test]
async fn passkey_sign_in_without_email_reveals_no_account() {
    let h = start_admin(0).await;
    let start = h
        .http
        .post(format!("{}/auth/passkey/start", h.base))
        .json(&json!({ "email": "" }))
        .send()
        .await
        .expect("discoverable start");
    assert_eq!(start.status(), StatusCode::OK);
    let body: Value = start.json().await.expect("json");
    let pk = &body["options"]["publicKey"];
    assert!(
        pk["allowCredentials"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "{pk}"
    );
    assert_eq!(pk["userVerification"], "required");
    let challenge_id = body["challenge_id"].as_str().expect("challenge id");

    // A credential nobody registered (bad user handle) is rejected.
    let finish = h
        .http
        .post(format!("{}/auth/passkey/finish", h.base))
        .json(&json!({
            "challenge_id": challenge_id,
            "credential": {
                "id": "AAAA",
                "rawId": "AAAA",
                "type": "public-key",
                "response": {
                    "authenticatorData": "AAAA",
                    "clientDataJSON": "AAAA",
                    "signature": "AAAA",
                    "userHandle": "AAAAAAAAAAAAAAAAAAAAAA"
                },
                "extensions": {}
            }
        }))
        .send()
        .await
        .expect("finish");
    assert_eq!(finish.status(), StatusCode::UNAUTHORIZED);
    assert!(finish.headers().get(reqwest::header::SET_COOKIE).is_none());

    // The challenge is single-use.
    let again = h
        .http
        .post(format!("{}/auth/passkey/finish", h.base))
        .json(&json!({
            "challenge_id": challenge_id,
            "credential": {
                "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": null },
                "extensions": {}
            }
        }))
        .send()
        .await
        .expect("finish again");
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
}

/// A corrupt stored passkey does not break sign-in for the account: it is
/// skipped, so an account with nothing else gets the usual 400, not a 500.
#[tokio::test]
async fn corrupt_stored_passkey_is_skipped_at_sign_in() {
    let store = Store::open_in_memory().expect("store");
    let smtp_json =
        r#"{"host":"smtp.example.com","port":587,"from":"deployer@example.com","tls":"starttls"}"#;
    store
        .complete_initial_setup("ops@example.com", smtp_json, 1)
        .expect("seed owner");
    store
        .insert_admin_passkey(
            "ops@example.com",
            "00000000-0000-0000-0000-000000000000",
            "AAAA",
            "broken",
            r#"{"cred":{}}"#,
            1,
        )
        .expect("seed corrupt passkey");
    let h = start_admin_with_store(0, store).await;
    let start = h
        .http
        .post(format!("{}/auth/passkey/start", h.base))
        .json(&json!({ "email": "ops@example.com" }))
        .send()
        .await
        .expect("start");
    assert_eq!(start.status(), StatusCode::BAD_REQUEST);
    let body: Value = start.json().await.expect("json");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|m| m.contains("No passkey is registered")),
        "{body}"
    );
}

/// OIDC subjects may use `*` after the first three segments only: a pattern
/// that would trust other repositories, or every event of one, is refused.
#[tokio::test]
async fn oidc_trigger_sub_patterns_are_checked_on_save() {
    let h = start_admin(0).await;
    let (cookie, csrf) = login_with_otp(&h, "ops@example.com").await;
    let save = |sub: &'static str| {
        let (cookie, csrf) = (cookie.clone(), csrf.clone());
        let h = &h;
        async move {
            h.http
                .post(format!("{}/api/admin/projects", h.base))
                .header(reqwest::header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .json(&json!({
                    "name": "oidc-app",
                    "config": {
                        "default_environment": "production",
                        "triggers": [{ "kind": "gitlab_oidc", "issuer": "github", "sub": sub }],
                        "fetches": [{
                            "source": "oci",
                            "image": "ghcr.io/acme/oidc-app",
                            "version_pattern": "^v\\d+$"
                        }],
                        "transforms": [],
                        "deliveries": []
                    }
                }))
                .send()
                .await
                .expect("save project")
        }
    };

    for bad in ["project_path:*:ref_type:tag:ref:v1", "repo:acme/app:*"] {
        let res = save(bad).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad}");
        let body: Value = res.json().await.expect("json");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|m| m.contains("OIDC subject")),
            "{bad}: {body}"
        );
    }
    let ok = save("project_path:acme/app:ref_type:tag:ref:v*").await;
    assert_eq!(ok.status(), StatusCode::OK);
}
