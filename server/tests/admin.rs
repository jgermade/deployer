//! End-to-end integration tests for the embedded admin panel (email OTP,
//! sessions, CSRF, passkey endpoints, queued-deploy cancellation, and
//! digest-pinned rollback).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deployer::{
    App, Backends, Job, Mailer, NoopMailer, NoopNotifier, NoopReporter, TargetRunner, router,
};
use deployer_artifact::{ArtifactError, CosignIdentity, Digest, Resolver, SignatureVerifier};
use deployer_config::{Config, Target};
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
    sent: Mutex<Vec<(String, String)>>,
}

impl FakeMailer {
    fn last_code(&self, email: &str) -> Option<String> {
        self.sent
            .lock()
            .expect("lock")
            .iter()
            .rev()
            .find(|(to, _)| to == email)
            .map(|(_, code)| code.clone())
    }

    fn count(&self) -> usize {
        self.sent.lock().expect("lock").len()
    }
}

impl Mailer for FakeMailer {
    async fn send_otp(&self, to: &str, code: &str, _expires_minutes: u64) -> Result<(), String> {
        self.sent
            .lock()
            .expect("lock")
            .push((to.to_owned(), code.to_owned()));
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

async fn start_admin(delay_ms: u64) -> AdminHarness {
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
            Store::open_in_memory().expect("store"),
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
