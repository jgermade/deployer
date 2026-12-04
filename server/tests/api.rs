//! End-to-end API tests with in-memory JWKS, registry, cosign and target.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deployer::{App, Backends, Job, NoopMailer, NoopNotifier, NoopReporter, TargetRunner, router};
use deployer_artifact::{ArtifactError, CosignIdentity, Digest, Resolver, SignatureVerifier};
use deployer_config::{Config, Target};
use deployer_oidc::{JwksFetcher, OidcError};
use deployer_store::Store;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

const KEY: &[u8] = include_bytes!("../../core/oidc/tests/fixtures/test-only-rsa-a.der");
const JWK: &str = include_str!("../../core/oidc/tests/fixtures/test-only-rsa-a.jwk.json");
const ISS: &str = "https://token.actions.githubusercontent.com";
const AUD: &str = "https://deploy.example.com";
const PROD_SUB: &str = "repo:owner/app:environment:production";
const STAGING_SUB: &str = "repo:owner/app:environment:staging";

const CONFIG: &str = r#"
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
      staging:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:staging
        target:
          type: script
          command: [/usr/local/bin/deploy, staging]
"#;

// ---------------------------------------------------------------- fakes

struct Fetcher;

impl JwksFetcher for Fetcher {
    async fn fetch(&self, _issuer: &str) -> Result<JwkSet, OidcError> {
        Ok(JwkSet {
            keys: vec![serde_json::from_str(JWK).expect("jwk")],
        })
    }
}

/// `vX.Y.Z` resolves to a digest made of the version's digits; `v9.9.9` is missing.
struct FakeResolver;

fn digest_for(version: &str) -> String {
    let digits: String = version.chars().filter(char::is_ascii_digit).collect();
    format!("sha256:{:0>64}", digits)
}

impl Resolver for FakeResolver {
    async fn resolve(&self, image: &str, tag: &str) -> Result<Digest, ArtifactError> {
        if tag == "v9.9.9" {
            return Err(ArtifactError::Resolve {
                reference: format!("{image}:{tag}"),
                message: "manifest unknown".into(),
            });
        }
        Digest::parse(&digest_for(tag))
    }
}

/// Signatures are valid except for the digest of `v6.6.6`.
struct FakeVerifier {
    verified: Mutex<Vec<String>>,
}

impl SignatureVerifier for FakeVerifier {
    async fn verify(
        &self,
        image: &str,
        digest: &Digest,
        identity: &CosignIdentity,
    ) -> Result<(), ArtifactError> {
        assert_eq!(
            identity.identity,
            "https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main"
        );
        self.verified
            .lock()
            .expect("lock")
            .push(format!("{image}@{digest}"));
        if digest.as_str() == digest_for("v6.6.6") {
            return Err(ArtifactError::Verification {
                reference: format!("{image}@{digest}"),
                message: "no matching signatures".into(),
            });
        }
        Ok(())
    }
}

/// Records jobs and the maximum number of concurrent runs per environment.
#[derive(Default)]
struct FakeRunner {
    jobs: Mutex<Vec<Job>>,
    active: Mutex<HashSet<String>>,
    overlaps: AtomicUsize,
    delay_ms: u64,
}

impl TargetRunner for FakeRunner {
    async fn run(&self, target: &Target, job: &Job) -> Result<(), String> {
        let Target::Script { command } = target else {
            panic!("unexpected target");
        };
        assert_eq!(command[1], job.environment);
        if !self
            .active
            .lock()
            .expect("lock")
            .insert(job.environment.clone())
        {
            self.overlaps.fetch_add(1, Ordering::SeqCst);
        }
        tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        self.active.lock().expect("lock").remove(&job.environment);
        self.jobs.lock().expect("lock").push(job.clone());
        Ok(())
    }
}

struct Fakes;

impl Backends for Fakes {
    type Fetcher = Fetcher;
    type Resolver = FakeResolver;
    type Verifier = FakeVerifier;
    type Runner = FakeRunner;
    type Mailer = NoopMailer;
    type Reporter = NoopReporter;
    type Notifier = NoopNotifier;
}

// ---------------------------------------------------------------- harness

struct Harness {
    base: String,
    http: reqwest::Client,
    app: Arc<App<Fakes>>,
}

async fn start(delay_ms: u64) -> Harness {
    let verifier = FakeVerifier {
        verified: Mutex::new(Vec::new()),
    };
    let runner = FakeRunner {
        delay_ms,
        ..Default::default()
    };
    let app = Arc::new(
        App::<Fakes>::new(
            Config::from_yaml(CONFIG).expect("config"),
            Fetcher,
            FakeResolver,
            verifier,
            runner,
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
    let service = router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, service).await });
    Harness {
        base: format!("http://{addr}"),
        http: reqwest::Client::new(),
        app,
    }
}

static JTI: AtomicUsize = AtomicUsize::new(0);

fn token_with(sub: &str, edit: impl FnOnce(&mut Value)) -> String {
    let now = jsonwebtoken::get_current_timestamp();
    let mut claims = json!({
        "iss": ISS,
        "aud": AUD,
        "sub": sub,
        "iat": now,
        "exp": now + 300,
        "jti": format!("jti-{}", JTI.fetch_add(1, Ordering::SeqCst)),
    });
    edit(&mut claims);
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-a".into());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(KEY)).expect("sign")
}

fn token(sub: &str) -> String {
    token_with(sub, |_| {})
}

impl Harness {
    async fn deploy(&self, token: &str, body: Value) -> (u16, Value) {
        let response = self
            .http
            .post(format!("{}/v1/deploys", self.base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, token: Option<&str>, path: &str) -> (u16, Value) {
        let mut request = self.http.get(format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.expect("request");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Polls a deploy until it reaches a final status.
    async fn wait(&self, sub: &str, id: i64) -> Value {
        let token = token(sub);
        for _ in 0..200 {
            let (status, body) = self.get(Some(&token), &format!("/v1/deploys/{id}")).await;
            assert_eq!(status, 200, "{body}");
            if body["status"] == "succeeded" || body["status"] == "failed" {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("deploy {id} did not finish");
    }
}

fn request(env: &str, version: &str) -> Value {
    json!({"project": "app", "environment": env, "version": version})
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn health_needs_no_auth() {
    let h = start(0).await;
    let response = h
        .http
        .get(format!("{}/healthz", h.base))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn deploy_runs_with_resolved_and_verified_digest() {
    let h = start(0).await;
    let (status, body) = h
        .deploy(&token(PROD_SUB), request("production", "v1.2.3"))
        .await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["status"], "queued");
    let id = body["id"].as_i64().expect("id");

    let record = h.wait(PROD_SUB, id).await;
    assert_eq!(record["status"], "succeeded", "{record}");
    assert_eq!(record["digest"], digest_for("v1.2.3"));
    assert_eq!(record["subject"], PROD_SUB);
    assert!(record.get("claims").is_none(), "claims are audit-only");

    let pinned = format!("ghcr.io/owner/app@{}", digest_for("v1.2.3"));
    assert_eq!(*h.app.signatures.verified.lock().expect("lock"), [pinned]);
    let jobs = h.app.runner.jobs.lock().expect("lock").clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].digest, digest_for("v1.2.3"));
    assert_eq!(jobs[0].version, "v1.2.3");
    assert_eq!(jobs[0].image, "ghcr.io/owner/app");
}

#[tokio::test]
async fn missing_or_invalid_token_is_unauthorized() {
    let h = start(0).await;
    let response = h
        .http
        .post(format!("{}/v1/deploys", h.base))
        .json(&request("production", "v1.0.0"))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 401);
    assert_eq!(response.headers()["www-authenticate"], "Bearer");

    let (status, body) = h
        .deploy("not-a-token", request("production", "v1.0.0"))
        .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "unauthorized");

    let expired = token_with(PROD_SUB, |c| {
        c["iat"] = json!(1_000_000_000);
        c["exp"] = json!(1_000_000_300);
    });
    let (status, _) = h.deploy(&expired, request("production", "v1.0.0")).await;
    assert_eq!(status, 401);
    assert!(h.app.runner.jobs.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn wrong_repo_is_forbidden_and_audited() {
    let h = start(0).await;
    let (status, body) = h
        .deploy(
            &token("repo:attacker/app:environment:production"),
            request("production", "v1.0.0"),
        )
        .await;
    assert_eq!(status, 403);
    assert_eq!(body["error"], "forbidden");
    assert_eq!(h.app.store.denial_count().expect("count"), 1);
}

#[tokio::test]
async fn token_for_another_environment_is_forbidden() {
    let h = start(0).await;
    let (status, _) = h
        .deploy(&token(STAGING_SUB), request("production", "v1.0.0"))
        .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn invalid_version_is_forbidden() {
    let h = start(0).await;
    for version in ["latest", "v1.0.0;id", "../v1.0.0"] {
        let (status, _) = h
            .deploy(&token(PROD_SUB), request("production", version))
            .await;
        assert_eq!(status, 403, "{version}");
    }
}

#[tokio::test]
async fn token_cannot_be_replayed() {
    let h = start(0).await;
    let token = token(PROD_SUB);
    let (status, _) = h.deploy(&token, request("production", "v1.0.0")).await;
    assert_eq!(status, 202);
    let (status, body) = h.deploy(&token, request("production", "v1.0.1")).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "token already used");
}

#[tokio::test]
async fn denied_request_does_not_burn_the_token() {
    let h = start(0).await;
    let token = token(PROD_SUB);
    let (status, _) = h.deploy(&token, request("production", "latest")).await;
    assert_eq!(status, 403);
    let (status, _) = h.deploy(&token, request("production", "v1.0.0")).await;
    assert_eq!(status, 202);
}

#[tokio::test]
async fn token_without_jti_is_rejected_for_deploys() {
    let h = start(0).await;
    let token = token_with(PROD_SUB, |c| {
        c.as_object_mut().expect("object").remove("jti");
    });
    let (status, _) = h.deploy(&token, request("production", "v1.0.0")).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn unknown_request_fields_are_rejected() {
    let h = start(0).await;
    let mut body = request("production", "v1.0.0");
    body["command"] = json!("rm -rf /");
    let (status, _) = h.deploy(&token(PROD_SUB), body).await;
    assert_eq!(status, 422);
    assert!(h.app.runner.jobs.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn invalid_signature_fails_the_deploy_before_the_target() {
    let h = start(0).await;
    let (_, body) = h
        .deploy(&token(PROD_SUB), request("production", "v6.6.6"))
        .await;
    let record = h.wait(PROD_SUB, body["id"].as_i64().expect("id")).await;
    assert_eq!(record["status"], "failed");
    assert!(
        record["error"]
            .as_str()
            .expect("error")
            .contains("no matching signatures"),
        "{record}"
    );
    assert!(h.app.runner.jobs.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn unresolvable_version_fails_the_deploy() {
    let h = start(0).await;
    let (_, body) = h
        .deploy(&token(PROD_SUB), request("production", "v9.9.9"))
        .await;
    let record = h.wait(PROD_SUB, body["id"].as_i64().expect("id")).await;
    assert_eq!(record["status"], "failed");
    assert_eq!(record["digest"], Value::Null);
    assert!(h.app.signatures.verified.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn deploys_to_one_environment_never_overlap() {
    let h = start(50).await;
    let mut ids = Vec::new();
    for i in 0..4 {
        let (status, body) = h
            .deploy(
                &token(PROD_SUB),
                request("production", &format!("v1.0.{i}")),
            )
            .await;
        assert_eq!(status, 202);
        ids.push(body["id"].as_i64().expect("id"));
    }
    for id in ids {
        assert_eq!(h.wait(PROD_SUB, id).await["status"], "succeeded");
    }
    assert_eq!(h.app.runner.overlaps.load(Ordering::SeqCst), 0);
    assert_eq!(h.app.runner.jobs.lock().expect("lock").len(), 4);
}

#[tokio::test]
async fn reads_are_scoped_to_the_callers_environment() {
    let h = start(0).await;
    let (_, body) = h
        .deploy(&token(PROD_SUB), request("production", "v2.0.0"))
        .await;
    let id = body["id"].as_i64().expect("id");
    h.wait(PROD_SUB, id).await;

    // A staging token cannot see production deploys, nor learn they exist.
    let staging = token(STAGING_SUB);
    let (status, _) = h.get(Some(&staging), &format!("/v1/deploys/{id}")).await;
    assert_eq!(status, 404);
    let (status, _) = h.get(Some(&staging), "/v1/deploys/999999").await;
    assert_eq!(status, 404);
    let (status, _) = h
        .get(Some(&staging), "/v1/projects/app/environments/production")
        .await;
    assert_eq!(status, 404);
    let (status, _) = h.get(None, &format!("/v1/deploys/{id}")).await;
    assert_eq!(status, 401);

    let (status, body) = h
        .get(
            Some(&token(PROD_SUB)),
            "/v1/projects/app/environments/production",
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["current"]["version"], "v2.0.0");
    assert_eq!(body["history"].as_array().expect("history").len(), 1);
}

#[tokio::test]
async fn metrics_exposes_prometheus_counters_without_leaking_project_names() {
    let h = start(0).await;
    let (status, body) = h
        .deploy(&token(PROD_SUB), request("production", "v1.0.0"))
        .await;
    assert_eq!(status, 202);
    let id = body["id"].as_i64().expect("id");
    h.wait(PROD_SUB, id).await;

    // Trigger one policy denial too.
    let (status, _) = h
        .deploy(&token(STAGING_SUB), request("production", "v1.0.0"))
        .await;
    assert_eq!(status, 403);

    let res = h
        .http
        .get(format!("{}/metrics", h.base))
        .send()
        .await
        .expect("get /metrics");
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let text = res.text().await.expect("body");
    assert!(text.contains("deployer_uptime_seconds "), "{text}");
    assert!(text.contains("deployer_setup_mode 0\n"), "{text}");
    assert!(
        text.contains("deployer_deploys_total{status=\"succeeded\"} 1\n"),
        "{text}"
    );
    assert!(text.contains("deployer_denials_total 1\n"), "{text}");
    // Must not leak project or environment names.
    assert!(!text.contains("production"), "{text}");
}

#[tokio::test]
async fn reload_config_updates_environments_and_rejects_restart_only_changes() {
    let h = start(0).await;

    // Before reload, `canary` environment does not exist -> 403.
    let (status, _) = h
        .deploy(&token(PROD_SUB), request("canary", "v1.0.0"))
        .await;
    assert_eq!(status, 403);

    // Hot-reload config adding `canary` environment.
    let canary = format!(
        "      canary:\n\
        \x20       allow:\n\
        \x20         - issuer: github\n\
        \x20           audience: https://deploy.example.com\n\
        \x20           claims:\n\
        \x20             sub: {PROD_SUB}\n\
        \x20       target:\n\
        \x20         type: script\n\
        \x20         command: [/usr/local/bin/deploy, canary]\n"
    );
    let extended_yaml = format!("{CONFIG}{canary}");
    let next_cfg = Config::from_yaml(&extended_yaml).expect("valid extended config");
    h.app.reload_config(next_cfg).expect("reload succeeds");

    // Immediately after reload, deploying to `canary` is accepted and succeeds!
    let (status, body) = h
        .deploy(&token(PROD_SUB), request("canary", "v1.0.0"))
        .await;
    assert_eq!(status, 202, "{body}");
    let id = body["id"].as_i64().expect("id");
    assert_eq!(h.wait(PROD_SUB, id).await["status"], "succeeded");

    // Changing a restart-only field (e.g. server.database) is rejected and keeps previous config.
    let bad_restart_yaml = extended_yaml.replace("/unused.db", "/other.db");
    let bad_cfg = Config::from_yaml(&bad_restart_yaml).expect("valid yaml");
    let err = h
        .app
        .reload_config(bad_cfg)
        .expect_err("must reject database change");
    assert!(err.contains("restart required"), "{err}");
    assert_eq!(
        h.app.config().server.database,
        std::path::PathBuf::from("/unused.db")
    );
}
