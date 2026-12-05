//! End-to-end tests for GitHub Deployments status reporting, including a local
//! mock GitHub REST API verifying RS256 App JWTs, installation token caching,
//! deployment creation, status transitions, and best-effort error resilience.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use deployer::{
    App, Backends, DeploymentReporter, DeploymentState, DeploymentTarget, GitHubReporter, Job,
    NoopMailer, NoopNotifier, TargetRunner, router,
};
use deployer_artifact::{ArtifactError, CosignIdentity, Digest, Resolver, SignatureVerifier};
use deployer_config::{Config, GitHubAppConfig, Target};
use deployer_oidc::{JwksFetcher, OidcError};
use deployer_store::Store;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::{Value, json};

const KEY: &[u8] = include_bytes!("../../core/oidc/tests/fixtures/test-only-rsa-a.der");
const JWK: &str = include_str!("../../core/oidc/tests/fixtures/test-only-rsa-a.jwk.json");
const ISS: &str = "https://token.actions.githubusercontent.com";
const AUD: &str = "https://deploy.example.com";
const PROD_SUB: &str = "repo:owner/app:environment:production";

fn config_yaml(api_base: &str) -> String {
    format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
github:
  app_id: 4242
  installation_id: 9999
  private_key_path: /unused/app.pem
  api_base: {api_base}
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    github_repo: owner/app
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        github_environment: prod-eu
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#
    )
}

// --- Mock GitHub REST API --------------------------------------------------

struct MockGitHubState {
    token_requests: AtomicUsize,
    next_deployment_id: AtomicUsize,
    fail_all: AtomicBool,
    created: Mutex<Vec<(String, Value)>>,
    statuses: Mutex<Vec<(String, u64, String)>>,
}

impl Default for MockGitHubState {
    fn default() -> Self {
        Self {
            token_requests: AtomicUsize::new(0),
            next_deployment_id: AtomicUsize::new(500),
            fail_all: AtomicBool::new(false),
            created: Mutex::new(Vec::new()),
            statuses: Mutex::new(Vec::new()),
        }
    }
}

fn verify_app_jwt(headers: &HeaderMap) -> bool {
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let jwk: Jwk = serde_json::from_str(JWK).expect("jwk");
    let key = DecodingKey::from_jwk(&jwk).expect("decoding key");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["4242"]);
    validation.validate_aud = false;
    jsonwebtoken::decode::<Value>(token, &key, &validation).is_ok()
}

fn check_install_token(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some("Bearer ghs_test_installation_token")
        && headers
            .get("x-github-api-version")
            .and_then(|v| v.to_str().ok())
            == Some("2022-11-28")
}

async fn mock_access_token(
    State(state): State<Arc<MockGitHubState>>,
    Path(installation_id): Path<u64>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if state.fail_all.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    if installation_id != 9999 || !verify_app_jwt(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad jwt" })),
        );
    }
    state.token_requests.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::CREATED,
        Json(json!({ "token": "ghs_test_installation_token" })),
    )
}

async fn mock_create_deployment(
    State(state): State<Arc<MockGitHubState>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if state.fail_all.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    if !check_install_token(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let id = state.next_deployment_id.fetch_add(1, Ordering::SeqCst) as u64;
    state
        .created
        .lock()
        .expect("lock")
        .push((format!("{owner}/{repo}"), body));
    (StatusCode::CREATED, Json(json!({ "id": id })))
}

async fn mock_create_status(
    State(state): State<Arc<MockGitHubState>>,
    Path((owner, repo, deployment_id)): Path<(String, String, u64)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if state.fail_all.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    if !check_install_token(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let st = body["state"].as_str().unwrap_or("").to_owned();
    state
        .statuses
        .lock()
        .expect("lock")
        .push((format!("{owner}/{repo}"), deployment_id, st));
    (StatusCode::CREATED, Json(json!({ "id": 1 })))
}

async fn start_mock_github() -> (String, Arc<MockGitHubState>) {
    let state = Arc::new(MockGitHubState::default());
    let app = Router::new()
        .route(
            "/app/installations/{installation_id}/access_tokens",
            post(mock_access_token),
        )
        .route(
            "/repos/{owner}/{repo}/deployments",
            post(mock_create_deployment),
        )
        .route(
            "/repos/{owner}/{repo}/deployments/{deployment_id}/statuses",
            post(mock_create_status),
        )
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), state)
}

// --- Deployer test fakes ---------------------------------------------------

struct Fetcher;
impl JwksFetcher for Fetcher {
    async fn fetch(&self, _issuer: &str) -> Result<JwkSet, OidcError> {
        Ok(JwkSet {
            keys: vec![serde_json::from_str(JWK).expect("jwk")],
        })
    }
}

struct FakeResolver;
impl Resolver for FakeResolver {
    async fn resolve(&self, _image: &str, tag: &str) -> Result<Digest, ArtifactError> {
        let digits: String = tag.chars().filter(char::is_ascii_digit).collect();
        Digest::parse(&format!("sha256:{:0>64}", digits))
    }
}

struct FakeVerifier;
impl SignatureVerifier for FakeVerifier {
    async fn verify(
        &self,
        image: &str,
        digest: &Digest,
        _identity: &CosignIdentity,
    ) -> Result<(), ArtifactError> {
        if digest.as_str().ends_with("666") {
            return Err(ArtifactError::Verification {
                reference: format!("{image}@{digest}"),
                message: "bad signature".into(),
            });
        }
        Ok(())
    }
}

#[derive(Default)]
struct FakeRunner {
    jobs: Mutex<Vec<Job>>,
}
impl TargetRunner for FakeRunner {
    async fn run(&self, _target: &Target, job: &Job) -> Result<(), String> {
        self.jobs.lock().expect("lock").push(job.clone());
        Ok(())
    }
}

struct GitHubBackends;
impl Backends for GitHubBackends {
    type Fetcher = Fetcher;
    type Resolver = FakeResolver;
    type Verifier = FakeVerifier;
    type Runner = FakeRunner;
    type Mailer = NoopMailer;
    type Reporter = GitHubReporter;
    type Notifier = NoopNotifier;
}

static JTI: AtomicUsize = AtomicUsize::new(1);

fn sign_oidc_token() -> String {
    let now = deployer::now();
    let jti = format!("gh-test-{}", JTI.fetch_add(1, Ordering::SeqCst));
    let claims = json!({
        "iss": ISS,
        "aud": AUD,
        "sub": PROD_SUB,
        "iat": now,
        "exp": now + 60,
        "jti": jti,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-a".into());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(KEY)).expect("sign")
}

// --- Tests -----------------------------------------------------------------

#[tokio::test]
async fn github_reporter_signs_app_jwt_and_caches_installation_token() {
    let (api_base, mock) = start_mock_github().await;
    let cfg = GitHubAppConfig {
        app_id: 4242,
        installation_id: 9999,
        private_key_path: "/unused.pem".into(),
        api_base,
        webhook_secret_env: None,
    };
    let reporter =
        GitHubReporter::with_encoding_key(&cfg, EncodingKey::from_rsa_der(KEY)).expect("reporter");

    let target = DeploymentTarget {
        repo: "owner/app",
        environment: "prod-eu",
        git_ref: "v1.0.0",
        deploy_id: 1,
    };
    let id = reporter
        .create_deployment(&target, "Deploy #1")
        .await
        .expect("create")
        .expect("id");
    assert_eq!(id, 500);

    reporter
        .report_status("owner/app", id, DeploymentState::InProgress, "running")
        .await
        .expect("in_progress");
    reporter
        .report_status("owner/app", id, DeploymentState::Success, "done")
        .await
        .expect("success");

    // Installation token was fetched once and reused across all 3 API calls.
    assert_eq!(mock.token_requests.load(Ordering::SeqCst), 1);
    let statuses = mock.statuses.lock().expect("lock").clone();
    assert_eq!(
        statuses,
        vec![
            ("owner/app".into(), 500, "in_progress".into()),
            ("owner/app".into(), 500, "success".into()),
        ]
    );
}

#[tokio::test]
async fn deploy_pipeline_reports_github_statuses_and_survives_github_outage() {
    let (api_base, mock) = start_mock_github().await;
    let config = Config::from_yaml(&config_yaml(&api_base)).expect("config");
    let gh_cfg = config.github.clone().expect("github config");
    let reporter = GitHubReporter::with_encoding_key(&gh_cfg, EncodingKey::from_rsa_der(KEY))
        .expect("reporter");

    let app = Arc::new(
        App::<GitHubBackends>::new(
            config,
            Fetcher,
            FakeResolver,
            FakeVerifier,
            FakeRunner::default(),
            NoopMailer,
            reporter,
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
    let http = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. Deploy without github_deployment_id -> creates deployment + queued -> in_progress -> success.
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_oidc_token())
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "v1.0.0",
        }))
        .send()
        .await
        .expect("deploy 1");
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // 2. Deploy with caller-supplied github_deployment_id=777 -> reuses 777, reports failure on bad sig (v6.6.6).
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_oidc_token())
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "v6.6.6",
            "github_deployment_id": 777,
        }))
        .send()
        .await
        .expect("deploy 2");
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // Wait for both deploys to finish reporting.
    for _ in 0..100 {
        if mock.statuses.lock().expect("lock").len() >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let created = mock.created.lock().expect("lock").clone();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].0, "owner/app");
    assert_eq!(created[0].1["environment"], "prod-eu");
    assert_eq!(created[0].1["ref"], "v1.0.0");

    let statuses = mock.statuses.lock().expect("lock").clone();
    assert!(statuses.contains(&("owner/app".into(), 500, "queued".into())));
    assert!(statuses.contains(&("owner/app".into(), 500, "in_progress".into())));
    assert!(statuses.contains(&("owner/app".into(), 500, "success".into())));
    assert!(statuses.contains(&("owner/app".into(), 777, "queued".into())));
    assert!(statuses.contains(&("owner/app".into(), 777, "in_progress".into())));
    assert!(statuses.contains(&("owner/app".into(), 777, "failure".into())));

    // 3. GitHub outage (HTTP 500) must NOT fail the deploy itself.
    mock.fail_all.store(true, Ordering::SeqCst);
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_oidc_token())
        .json(&json!({
            "project": "app",
            "environment": "production",
            "version": "v2.0.0",
        }))
        .send()
        .await
        .expect("deploy 3");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let accepted: Value = res.json().await.expect("json");
    let id3 = accepted["id"].as_i64().expect("id");

    let mut final_status = None;
    for _ in 0..100 {
        let rec = app.store.get(id3).expect("get").expect("exists");
        if rec.status.is_final() {
            final_status = Some(rec.status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(final_status, Some(deployer_store::Status::Succeeded));
}

#[tokio::test]
async fn github_deployment_webhook_verifies_hmac_deduplicates_and_enforces_policy() {
    let (api_base, mock) = start_mock_github().await;
    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
github:
  app_id: 4242
  installation_id: 9999
  private_key_path: /unused/app.pem
  api_base: {api_base}
  webhook_secret_env: GH_WEBHOOK_SECRET
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    github_repo: owner/app
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        github_environment: prod-eu
        allow_github_deployments:
          - creators: [octocat]
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#
    );
    let config = Config::from_yaml(&yaml).expect("config");
    let gh_cfg = config.github.clone().expect("github config");
    let reporter = GitHubReporter::with_encoding_key(&gh_cfg, EncodingKey::from_rsa_der(KEY))
        .expect("reporter");

    let secret = b"webhook-hmac-secret";
    let app = Arc::new(
        App::<GitHubBackends>::new(
            config,
            Fetcher,
            FakeResolver,
            FakeVerifier,
            FakeRunner::default(),
            NoopMailer,
            reporter,
            NoopNotifier,
            Store::open_in_memory().expect("store"),
        )
        .expect("app")
        .with_github_webhook_secret(secret.to_vec()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, service).await });
    let http = reqwest::Client::new();
    let url = format!("http://{addr}/v1/webhooks/github");

    let sign = |body: &[u8]| format!("sha256={}", deployer::hmac_sha256_hex(secret, body));

    // 1. Bad signature -> 401.
    let res = http
        .post(&url)
        .header("x-github-event", "ping")
        .header("x-hub-signature-256", "sha256=deadbeef")
        .body("{}")
        .send()
        .await
        .expect("bad sig");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Ping with valid signature -> 200.
    let ping_body = b"{\"zen\":\"keep it simple\"}";
    let res = http
        .post(&url)
        .header("x-github-event", "ping")
        .header("x-hub-signature-256", sign(ping_body))
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("ping");
    assert_eq!(res.status(), StatusCode::OK);

    // 3. Valid deployment event -> 202 + deploys + reports statuses on deployment 888.
    let deploy_body = serde_json::to_vec(&json!({
        "action": "created",
        "repository": { "full_name": "owner/app" },
        "deployment": {
            "id": 888,
            "environment": "prod-eu",
            "ref": "v3.1.0",
            "creator": { "login": "octocat" }
        }
    }))
    .expect("json");
    let res = http
        .post(&url)
        .header("x-github-event", "deployment")
        .header("x-github-delivery", "delivery-001")
        .header("x-hub-signature-256", sign(&deploy_body))
        .body(deploy_body.clone())
        .send()
        .await
        .expect("valid deployment");
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // 4. Replay of the same delivery ID -> 409 Conflict.
    let replay = http
        .post(&url)
        .header("x-github-event", "deployment")
        .header("x-github-delivery", "delivery-001")
        .header("x-hub-signature-256", sign(&deploy_body))
        .body(deploy_body)
        .send()
        .await
        .expect("replay");
    assert_eq!(replay.status(), StatusCode::CONFLICT);

    // 5. Unauthorized creator -> 403 Forbidden + recorded in denials table.
    let denied_body = serde_json::to_vec(&json!({
        "action": "created",
        "repository": { "full_name": "owner/app" },
        "deployment": {
            "id": 889,
            "environment": "prod-eu",
            "ref": "v3.1.0",
            "creator": { "login": "intruder" }
        }
    }))
    .expect("json");
    let denied = http
        .post(&url)
        .header("x-github-event", "deployment")
        .header("x-github-delivery", "delivery-002")
        .header("x-hub-signature-256", sign(&denied_body))
        .body(denied_body)
        .send()
        .await
        .expect("denied");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(app.store.denial_count().expect("denials"), 1);

    // Wait for deployment 888 to finish and verify GitHub status reports.
    for _ in 0..100 {
        if mock
            .statuses
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, id, st)| *id == 888 && st == "success")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let statuses = mock.statuses.lock().expect("lock").clone();
    assert!(statuses.contains(&("owner/app".into(), 888, "queued".into())));
    assert!(statuses.contains(&("owner/app".into(), 888, "in_progress".into())));
    assert!(statuses.contains(&("owner/app".into(), 888, "success".into())));
}

#[tokio::test]
async fn github_webhook_handles_release_published_and_push_tag_events() {
    let (api_base, _mock) = start_mock_github().await;
    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
github:
  app_id: 42
  installation_id: 99
  private_key_path: /unused/app.pem
  api_base: {api_base}
  webhook_secret_env: GH_WEBHOOK_SECRET
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    github_repo: owner/app
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow_github_deployments:
          - creators: [octocat]
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#
    );
    let config = Config::from_yaml(&yaml).expect("config");
    let gh_cfg = config.github.clone().expect("github config");
    let reporter = GitHubReporter::with_encoding_key(&gh_cfg, EncodingKey::from_rsa_der(KEY))
        .expect("reporter");

    let secret = b"release-tag-secret";
    let app = Arc::new(
        App::<GitHubBackends>::new(
            config,
            Fetcher,
            FakeResolver,
            FakeVerifier,
            FakeRunner::default(),
            NoopMailer,
            reporter,
            NoopNotifier,
            Store::open_in_memory().expect("store"),
        )
        .expect("app")
        .with_github_webhook_secret(secret.to_vec()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, service).await });
    let http = reqwest::Client::new();
    let url = format!("http://{addr}/v1/webhooks/github");
    let sign = |body: &[u8]| format!("sha256={}", deployer::hmac_sha256_hex(secret, body));

    // 1. Draft release is ignored (200 OK, no deploy queued).
    let draft_body = serde_json::to_vec(&json!({
        "action": "published",
        "repository": { "full_name": "owner/app" },
        "release": { "tag_name": "v4.0.0", "draft": true },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let draft = http
        .post(&url)
        .header("x-github-event", "release")
        .header("x-github-delivery", "rel-draft-1")
        .header("x-hub-signature-256", sign(&draft_body))
        .body(draft_body)
        .send()
        .await
        .expect("draft");
    assert_eq!(draft.status(), StatusCode::OK);

    // 2. Published non-draft release queues a deploy (202 Accepted).
    let rel_body = serde_json::to_vec(&json!({
        "action": "published",
        "repository": { "full_name": "owner/app" },
        "release": { "tag_name": "v4.1.0", "draft": false },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let rel = http
        .post(&url)
        .header("x-github-event", "release")
        .header("x-github-delivery", "rel-pub-1")
        .header("x-hub-signature-256", sign(&rel_body))
        .body(rel_body.clone())
        .send()
        .await
        .expect("release");
    assert_eq!(rel.status(), StatusCode::ACCEPTED);
    let rel_json: serde_json::Value = rel.json().await.expect("rel json");
    assert_eq!(rel_json["ids"].as_array().expect("ids").len(), 1);

    // Replay of the same release delivery -> 409 Conflict.
    let rel_replay = http
        .post(&url)
        .header("x-github-event", "release")
        .header("x-github-delivery", "rel-pub-1")
        .header("x-hub-signature-256", sign(&rel_body))
        .body(rel_body)
        .send()
        .await
        .expect("rel replay");
    assert_eq!(rel_replay.status(), StatusCode::CONFLICT);

    // 3. Branch push (non-tag) is ignored (200 OK).
    let branch_push = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "deleted": false,
        "repository": { "full_name": "owner/app" },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let bp = http
        .post(&url)
        .header("x-github-event", "push")
        .header("x-github-delivery", "push-branch-1")
        .header("x-hub-signature-256", sign(&branch_push))
        .body(branch_push)
        .send()
        .await
        .expect("branch push");
    assert_eq!(bp.status(), StatusCode::OK);

    // 4. Tag push queues a deploy (202 Accepted).
    let tag_push = serde_json::to_vec(&json!({
        "ref": "refs/tags/v4.2.0",
        "deleted": false,
        "repository": { "full_name": "owner/app" },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let tp = http
        .post(&url)
        .header("x-github-event", "push")
        .header("x-github-delivery", "push-tag-1")
        .header("x-hub-signature-256", sign(&tag_push))
        .body(tag_push)
        .send()
        .await
        .expect("tag push");
    assert_eq!(tp.status(), StatusCode::ACCEPTED);
    let tp_json: serde_json::Value = tp.json().await.expect("tp json");
    let tag_deploy_id = tp_json["ids"][0].as_i64().expect("deploy id");

    // 5. Unauthorized actor on tag push -> 403 Forbidden.
    let bad_actor = serde_json::to_vec(&json!({
        "ref": "refs/tags/v4.2.1",
        "deleted": false,
        "repository": { "full_name": "owner/app" },
        "sender": { "login": "intruder" }
    }))
    .expect("json");
    let denied = http
        .post(&url)
        .header("x-github-event", "push")
        .header("x-github-delivery", "push-tag-2")
        .header("x-hub-signature-256", sign(&bad_actor))
        .body(bad_actor)
        .send()
        .await
        .expect("denied tag");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // Wait for tag deploy to succeed.
    for _ in 0..100 {
        if let Some(d) = app.store.get(tag_deploy_id).expect("get")
            && d.status == deployer_store::Status::Succeeded
        {
            assert_eq!(d.version, "v4.2.0");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("tag push deploy did not reach succeeded");
}

#[tokio::test]
async fn github_branch_push_propagates_branch_and_sha_into_trigger_context() {
    let (api_base, _mock) = start_mock_github().await;
    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
github:
  app_id: 42
  installation_id: 99
  private_key_path: /unused/app.pem
  api_base: {api_base}
  webhook_secret_env: GH_WEBHOOK_SECRET
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  staging-app:
    github_repo: owner/staging-app
    artifact:
      image: ghcr.io/owner/staging-app
      version_pattern: '^(main|v\d+\.\d+\.\d+)$'
      cosign:
        identity: https://github.com/owner/staging-app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      staging:
        allow_github_deployments:
          - creators: [octocat]
            ref_pattern: '^main$'
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/staging-app:environment:staging
        target:
          type: script
          command: [/usr/local/bin/deploy, staging]
"#
    );
    let config = Config::from_yaml(&yaml).expect("config");
    let gh_cfg = config.github.clone().expect("github config");
    let reporter = GitHubReporter::with_encoding_key(&gh_cfg, EncodingKey::from_rsa_der(KEY))
        .expect("reporter");

    let secret = b"branch-push-secret";
    let app = Arc::new(
        App::<GitHubBackends>::new(
            config,
            Fetcher,
            FakeResolver,
            FakeVerifier,
            FakeRunner::default(),
            NoopMailer,
            reporter,
            NoopNotifier,
            Store::open_in_memory().expect("store"),
        )
        .expect("app")
        .with_github_webhook_secret(secret.to_vec()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, service).await });
    let http = reqwest::Client::new();
    let url = format!("http://{addr}/v1/webhooks/github");

    let body = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "after": "0123456789abcdef0123456789abcdef01234567",
        "deleted": false,
        "repository": { "full_name": "owner/staging-app" },
        "sender": { "login": "octocat" }
    }))
    .expect("json");
    let sig = format!("sha256={}", deployer::hmac_sha256_hex(secret, &body));
    let res = http
        .post(&url)
        .header("x-github-event", "push")
        .header("x-github-delivery", "branch-push-1")
        .header("x-hub-signature-256", sig)
        .body(body)
        .send()
        .await
        .expect("branch push");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let json: serde_json::Value = res.json().await.expect("json");
    let id = json["ids"][0].as_i64().expect("id");

    for _ in 0..100 {
        if let Some(d) = app.store.get(id).expect("get")
            && d.status == deployer_store::Status::Succeeded
        {
            assert_eq!(d.version, "main");
            let jobs = app.runner.jobs.lock().expect("lock");
            let job = jobs.iter().find(|j| j.deploy_id == id).expect("ran job");
            assert_eq!(job.trigger.kind, "github_push");
            assert_eq!(job.trigger.branch.as_deref(), Some("main"));
            assert_eq!(job.trigger.tag, None);
            assert_eq!(
                job.trigger.sha.as_deref(),
                Some("0123456789abcdef0123456789abcdef01234567")
            );
            assert_eq!(job.trigger.repo.as_deref(), Some("owner/staging-app"));
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("branch push deploy did not reach succeeded");
}
