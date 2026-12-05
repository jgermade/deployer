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

fn extract_csrf(html: &str) -> String {
    let needle = "name=\"csrf_token\" value=\"";
    let start = html.find(needle).expect("csrf_token hidden input") + needle.len();
    let end = html[start..].find('"').expect("closing quote");
    html[start..start + end].to_owned()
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

    let dash = h
        .http
        .get(format!("{}/", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("dashboard");
    assert_eq!(dash.status(), StatusCode::OK);
    let html = dash.text().await.expect("html");
    let csrf = extract_csrf(&html);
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

    // Unauthenticated `/` redirects to `/login`.
    let res = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login")
    );

    // Step 1 `/login` asks for the email once (no OTP code form yet).
    let step1 = h
        .http
        .get(format!("{}/login", h.base))
        .send()
        .await
        .expect("get /login")
        .text()
        .await
        .expect("step1 body");
    assert!(step1.contains("id=\"login-email\""));
    assert!(!step1.contains("id=\"otp-code\""));
    assert!(!step1.contains("id=\"otp-email\""));

    // Unauthorized email gets the same step-2 redirect without sending any email.
    let res = post_form(
        &h,
        "/auth/otp/request",
        None,
        &[("email", "stranger@example.com")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let stranger_loc = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        stranger_loc.starts_with("/login?email=stranger%40example.com&msg="),
        "unexpected redirect for unauthorized email: {stranger_loc}"
    );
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
    let ops_loc = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ops_loc.starts_with("/login?email=ops%40example.com&msg="),
        "unexpected redirect for authorized email: {ops_loc}"
    );
    let code = h.app.mailer.last_code("ops@example.com").expect("code");
    assert_eq!(code.len(), 6);

    // Step 2 `/login?email=...` renders only the 6-digit code input + hidden email.
    let step2 = h
        .http
        .get(format!("{}{}", h.base, ops_loc))
        .send()
        .await
        .expect("get /login step 2")
        .text()
        .await
        .expect("step2 body");
    assert!(step2.contains("id=\"otp-code\""));
    assert!(step2.contains("type=\"hidden\" name=\"email\" value=\"ops@example.com\""));
    assert!(step2.contains("Use different email"));
    assert!(!step2.contains("id=\"login-email\""));

    let wrong = post_form(
        &h,
        "/auth/otp/verify",
        None,
        &[("email", "ops@example.com"), ("code", "000000")],
    )
    .await;
    assert!(extract_cookie_header(&wrong).is_none());
    let wrong_loc = wrong
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        wrong_loc.starts_with("/login?email=ops%40example.com&err="),
        "wrong code should stay on step 2: {wrong_loc}"
    );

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

    // Dashboard returns 200 with security headers and rendered denial.
    let dash = h
        .http
        .get(format!("{}/", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("dashboard");
    assert_eq!(dash.status(), StatusCode::OK);
    assert_eq!(
        dash.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        dash.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(dash.headers().contains_key("content-security-policy"));
    let html = dash.text().await.expect("html");
    assert!(html.contains("ops@example.com"));
    assert!(html.contains("repo:evil/app:ref:main"));
    let csrf = extract_csrf(&html);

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
        .get(format!("{}/", h.base))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("after logout");
    assert_eq!(after.status(), StatusCode::SEE_OTHER);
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

    // `/` and `/login` redirect to `/setup`.
    let root = h
        .http
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("get /");
    assert_eq!(root.status(), StatusCode::SEE_OTHER);
    assert_eq!(root.headers().get("location").expect("location"), "/setup");

    let login = h
        .http
        .get(format!("{}/login", h.base))
        .send()
        .await
        .expect("get /login");
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    assert_eq!(login.headers().get("location").expect("location"), "/setup");

    // GET /setup renders the wizard pre-filled from YAML SMTP defaults.
    let setup_html = h
        .http
        .get(format!("{}/setup", h.base))
        .send()
        .await
        .expect("get /setup")
        .text()
        .await
        .expect("body");
    assert!(setup_html.contains("Initial setup"));
    assert!(setup_html.contains("smtp.example.com"));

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

    // After setup, `/setup` redirects to `/`, and the owner's session opens the dashboard.
    let after_setup = h
        .http
        .get(format!("{}/setup", h.base))
        .send()
        .await
        .expect("get /setup after");
    assert_eq!(after_setup.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        after_setup.headers().get("location").expect("location"),
        "/"
    );

    let dash = h
        .http
        .get(format!("{}/", h.base))
        .header("cookie", &cookie)
        .send()
        .await
        .expect("get /");
    assert_eq!(dash.status(), StatusCode::OK);
    let dash_html = dash.text().await.expect("body");
    assert!(dash_html.contains("boss@example.com"));
    assert!(dash_html.contains("/users"));
    assert!(dash_html.contains("/settings"));
}

#[tokio::test]
async fn rbac_enforces_owner_admin_and_member_permissions() {
    let h = start_admin(0).await;

    // Owner (`ops@example.com`) signs in and adds a `member` via `/users/add`.
    let (owner_cookie, owner_csrf) = login_with_otp(&h, "ops@example.com").await;
    let owner_users = h
        .http
        .get(format!("{}/users", h.base))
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
    let member_html = member_dash.text().await.expect("body");
    assert!(!member_html.contains("/users"));
    assert!(!member_html.contains("/settings"));
    assert!(!member_html.contains("/cancel"));
    assert!(!member_html.contains("/rollback"));

    for path in ["/users", "/settings"] {
        let res = h
            .http
            .get(format!("{}{path}", h.base))
            .header("cookie", &member_cookie)
            .send()
            .await
            .expect("get owner route");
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

    // `admin` (`second@example.com`): can cancel & rollback, denied (403) on `/users` & `/settings`.
    let (admin_cookie, admin_csrf) = login_with_otp(&h, "second@example.com").await;
    let admin_dash = h
        .http
        .get(format!("{}/", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("admin dash");
    assert_eq!(admin_dash.status(), StatusCode::OK);
    let admin_html = admin_dash.text().await.expect("body");
    assert!(!admin_html.contains("/users"));
    assert!(!admin_html.contains("/settings"));
    assert!(admin_html.contains("/cancel"));

    for path in ["/users", "/settings"] {
        let res = h
            .http
            .get(format!("{}{path}", h.base))
            .header("cookie", &admin_cookie)
            .send()
            .await
            .expect("get owner route");
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "admin on {path}");
    }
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
    let filtered = h
        .http
        .get(format!("{}/?status=failed", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("get filtered");
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered_html = filtered.text().await.expect("body");
    assert!(filtered_html.contains("v1.2.4"));
    assert!(!filtered_html.contains(&format!("/deploys/{ok_id}\">#{ok_id}")));

    // Admin views deploy detail page: sees full digest, duration, and rollback button.
    let detail_admin = h
        .http
        .get(format!("{}/deploys/{ok_id}", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("detail admin");
    assert_eq!(detail_admin.status(), StatusCode::OK);
    let detail_admin_html = detail_admin.text().await.expect("body");
    assert!(detail_admin_html.contains(&ok_digest));
    assert!(detail_admin_html.contains("15s"));
    assert!(detail_admin_html.contains("Roll back to this digest"));

    // Member views deploy detail page: sees full digest and error, no rollback button.
    let (member_cookie, _) = login_with_otp(&h, "viewer@example.com").await;
    let detail_member = h
        .http
        .get(format!("{}/deploys/{ok_id}", h.base))
        .header("cookie", &member_cookie)
        .send()
        .await
        .expect("detail member");
    assert_eq!(detail_member.status(), StatusCode::OK);
    let detail_member_html = detail_member.text().await.expect("body");
    assert!(detail_member_html.contains(&ok_digest));
    assert!(!detail_member_html.contains("Roll back to this digest"));

    // Unknown deploy ID returns 404.
    let missing = h
        .http
        .get(format!("{}/deploys/999999", h.base))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .expect("missing");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Styleguide requires auth and renders the component catalog.
    let unauth_sg = h
        .http
        .get(format!("{}/styleguide", h.base))
        .send()
        .await
        .expect("unauth styleguide");
    assert_eq!(unauth_sg.status(), StatusCode::SEE_OTHER);

    let sg = h
        .http
        .get(format!("{}/styleguide", h.base))
        .header("cookie", &member_cookie)
        .send()
        .await
        .expect("member styleguide");
    assert_eq!(sg.status(), StatusCode::OK);
    let sg_html = sg.text().await.expect("body");
    assert!(sg_html.contains("Industrial UI Styleguide"));
    assert!(sg_html.contains("Assembly-line pipeline tracker"));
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
