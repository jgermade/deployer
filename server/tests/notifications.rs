//! End-to-end tests for outbound deploy notifications (signed JSON webhooks and
//! Slack Incoming Webhooks), including HMAC-SHA256 verification, event/project
//! filtering, and resilience when notification endpoints fail.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use deployer::{
    App, Backends, HttpNotifier, Job, NoopMailer, NoopReporter, TargetRunner, hmac_sha256_hex,
    router,
};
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
const SUB: &str = "repo:owner/app:environment:production";
const WEBHOOK_SECRET: &str = "super-secret-signing-key";

type WebhookCall = (Option<String>, Option<String>, Vec<u8>);

#[derive(Default)]
struct ReceiverState {
    fail_all: AtomicBool,
    webhooks: Mutex<Vec<WebhookCall>>,
    slacks: Mutex<Vec<String>>,
}

async fn recv_webhook(
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if state.fail_all.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    let event = headers
        .get("x-deployer-event")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let sig = headers
        .get("x-deployer-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state
        .webhooks
        .lock()
        .expect("lock")
        .push((event, sig, body.to_vec()));
    StatusCode::OK
}

async fn recv_slack(
    State(state): State<Arc<ReceiverState>>,
    Json(body): Json<Value>,
) -> StatusCode {
    if state.fail_all.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    let text = body["text"].as_str().unwrap_or("").to_owned();
    state.slacks.lock().expect("lock").push(text);
    StatusCode::OK
}

async fn start_receiver() -> (String, Arc<ReceiverState>) {
    let state = Arc::new(ReceiverState::default());
    let app = Router::new()
        .route("/webhook", post(recv_webhook))
        .route("/slack", post(recv_slack))
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), state)
}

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

struct FakeRunner;
impl TargetRunner for FakeRunner {
    async fn run(&self, _target: &Target, _job: &Job) -> Result<(), String> {
        Ok(())
    }
}

struct NotifyBackends;
impl Backends for NotifyBackends {
    type Fetcher = Fetcher;
    type Resolver = FakeResolver;
    type Verifier = FakeVerifier;
    type Runner = FakeRunner;
    type Mailer = NoopMailer;
    type Reporter = NoopReporter;
    type Notifier = HttpNotifier;
}

static JTI: AtomicUsize = AtomicUsize::new(1);

fn sign_token() -> String {
    let now = deployer::now();
    let jti = format!("notify-{}", JTI.fetch_add(1, Ordering::SeqCst));
    let claims = json!({
        "iss": ISS,
        "aud": AUD,
        "sub": SUB,
        "iat": now,
        "exp": now + 60,
        "jti": jti,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-a".into());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(KEY)).expect("sign")
}

#[tokio::test]
async fn notifications_deliver_signed_webhook_and_filtered_slack_and_survive_errors() {
    let (recv_base, recv) = start_receiver().await;
    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
notifications:
  - type: webhook
    url: {recv_base}/webhook
    secret_env: TEST_WEBHOOK_SECRET
    events: [succeeded, failed]
  - type: slack
    url: {recv_base}/slack
    events: [failed]
    projects: [app]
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
"#
    );
    let config = Config::from_yaml(&yaml).expect("config");
    let notifier = HttpNotifier::from_config_with_env(&config.notifications, |name| {
        (name == "TEST_WEBHOOK_SECRET").then(|| WEBHOOK_SECRET.to_owned())
    })
    .expect("notifier");

    let app = Arc::new(
        App::<NotifyBackends>::new(
            config,
            Fetcher,
            FakeResolver,
            FakeVerifier,
            FakeRunner,
            NoopMailer,
            NoopReporter,
            notifier,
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

    // 1. Succeeded deploy -> hits webhook only (Slack is filtered to `failed`).
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_token())
        .json(&json!({ "project": "app", "environment": "production", "version": "v1.0.0" }))
        .send()
        .await
        .expect("deploy 1");
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // 2. Failed deploy (v6.6.6) -> hits both webhook and Slack.
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_token())
        .json(&json!({ "project": "app", "environment": "production", "version": "v6.6.6" }))
        .send()
        .await
        .expect("deploy 2");
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    for _ in 0..100 {
        if recv.webhooks.lock().expect("lock").len() >= 2
            && !recv.slacks.lock().expect("lock").is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let webhooks = recv.webhooks.lock().expect("lock").clone();
    assert_eq!(webhooks.len(), 2);
    for (event_hdr, sig_hdr, raw_body) in &webhooks {
        let expected_sig = format!(
            "sha256={}",
            hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), raw_body)
        );
        assert_eq!(sig_hdr.as_deref(), Some(expected_sig.as_str()));
        let parsed: Value = serde_json::from_slice(raw_body).expect("json");
        assert_eq!(event_hdr.as_deref(), parsed["event"].as_str());
        assert_eq!(parsed["project"], "app");
        assert_eq!(parsed["actor"], SUB);
    }

    let slacks = recv.slacks.lock().expect("lock").clone();
    assert_eq!(slacks.len(), 1);
    assert!(slacks[0].contains("*failed*"), "{}", slacks[0]);
    assert!(slacks[0].contains("v6.6.6"), "{}", slacks[0]);

    // 3. Failing notification endpoint must NOT break the deploy.
    recv.fail_all.store(true, Ordering::SeqCst);
    let res = http
        .post(format!("{base}/v1/deploys"))
        .bearer_auth(sign_token())
        .json(&json!({ "project": "app", "environment": "production", "version": "v2.0.0" }))
        .send()
        .await
        .expect("deploy 3");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let id3 = res.json::<Value>().await.expect("json")["id"]
        .as_i64()
        .expect("id");
    let mut status = None;
    for _ in 0..100 {
        let rec = app.store.get(id3).expect("get").expect("exists");
        if rec.status.is_final() {
            status = Some(rec.status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, Some(deployer_store::Status::Succeeded));
}

type Captured = Arc<Mutex<Vec<(String, Value)>>>;

async fn capture(
    State(seen): State<Captured>,
    uri: axum::http::Uri,
    Json(body): Json<Value>,
) -> StatusCode {
    seen.lock()
        .expect("lock")
        .push((uri.path().to_owned(), body));
    StatusCode::OK
}

#[tokio::test]
async fn messaging_apps_receive_their_own_payload_shapes() {
    use deployer::{DeployEvent, Notifier};
    use deployer_config::NotificationEvent;

    let seen: Captured = Arc::default();
    let app = Router::new()
        .fallback(post(capture))
        .with_state(Arc::clone(&seen));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });

    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
notifications:
  - type: teams
    url: {base}/teams
  - type: discord
    url: {base}/discord
  - type: google_chat
    url: {base}/chat
  - type: telegram
    bot_token_env: TEST_TELEGRAM_TOKEN
    chat_id: '-100123'
    api_base: {base}
    events: [failed]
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
"#
    );
    let config = Config::from_yaml(&yaml).expect("config");

    // A missing bot token is a startup error, not a silent drop.
    assert!(HttpNotifier::from_config_with_env(&config.notifications, |_| None).is_err());

    let notifier = HttpNotifier::from_config_with_env(&config.notifications, |name| {
        (name == "TEST_TELEGRAM_TOKEN").then(|| "123:test-token".to_owned())
    })
    .expect("notifier");

    let event = DeployEvent {
        deploy_id: 7,
        project: "app",
        environment: "production",
        version: "v1.2.3",
        digest: Some("sha256:0123456789abcdef0123"),
        event: NotificationEvent::Failed,
        actor: "@everyone",
        error: Some("boom"),
    };
    notifier.notify(&event).await;
    // Telegram only listens to `failed`; a success reaches the other three.
    notifier
        .notify(&DeployEvent {
            event: NotificationEvent::Succeeded,
            error: None,
            ..event.clone()
        })
        .await;

    let seen = seen.lock().expect("lock").clone();
    let by_path = |p: &str| -> Vec<Value> {
        seen.iter()
            .filter(|(path, _)| path == p)
            .map(|(_, b)| b.clone())
            .collect()
    };

    let teams = by_path("/teams");
    assert_eq!(teams.len(), 2);
    let card = &teams[0]["attachments"][0];
    assert_eq!(
        card["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    let text = card["content"]["body"][0]["text"].as_str().expect("text");
    assert!(text.contains("app/production v1.2.3"), "{text}");
    assert!(text.contains("failed") && text.contains("boom"), "{text}");

    let discord = by_path("/discord");
    assert_eq!(discord.len(), 2);
    assert!(
        discord[0]["content"]
            .as_str()
            .expect("content")
            .contains("#7")
    );
    assert_eq!(discord[0]["allowed_mentions"]["parse"], json!([]));

    let chat = by_path("/chat");
    assert_eq!(chat.len(), 2);
    assert!(chat[0]["text"].as_str().expect("text").contains("*failed*"));

    let telegram = by_path("/bot123:test-token/sendMessage");
    assert_eq!(telegram.len(), 1, "only the failed event");
    assert_eq!(telegram[0]["chat_id"], "-100123");
    assert!(telegram[0]["text"].as_str().expect("text").contains("boom"));
}

#[tokio::test]
async fn channels_saved_in_the_admin_panel_are_delivered_after_reload() {
    use deployer::{DeployEvent, Notifier};
    use deployer_config::NotificationEvent;

    let seen: Captured = Arc::default();
    let receiver = Router::new()
        .fallback(post(capture))
        .with_state(Arc::clone(&seen));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, receiver).await });

    // No YAML notifications at all: everything comes from the admin settings.
    let yaml = r#"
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
    let config = Config::from_yaml(yaml).expect("config");
    let notifier = HttpNotifier::from_config(&config.notifications).expect("notifier");
    let app = App::<NotifyBackends>::new(
        config,
        Fetcher,
        FakeResolver,
        FakeVerifier,
        FakeRunner,
        NoopMailer,
        NoopReporter,
        notifier,
        Store::open_in_memory().expect("store"),
    )
    .expect("app");

    let saved = json!([
        { "name": "ops-discord", "kind": "discord", "url": format!("{base}/discord"), "events": ["failed"] },
        { "name": "hook", "kind": "webhook", "url": format!("{base}/hook"), "secret": WEBHOOK_SECRET, "events": [] },
        // Broken entries are skipped, not fatal.
        { "name": "bad", "kind": "carrier-pigeon", "url": format!("{base}/x") },
        { "name": "no-token", "kind": "telegram", "chat_id": "-1" },
    ]);
    app.store
        .set_admin_setting("notifications", &saved.to_string(), 1)
        .expect("save setting");

    let event = DeployEvent {
        deploy_id: 9,
        project: "app",
        environment: "production",
        version: "v2.0.0",
        digest: None,
        event: NotificationEvent::Failed,
        actor: "ops",
        error: Some("boom"),
    };

    // Before loading, nothing is delivered.
    app.notifier.notify(&event).await;
    assert!(seen.lock().expect("lock").is_empty());

    app.load_ui_notifications().await;
    assert_eq!(app.notifier.ui_channel_count(), 2);
    app.notifier.notify(&event).await;
    app.notifier
        .notify(&DeployEvent {
            event: NotificationEvent::Succeeded,
            error: None,
            ..event.clone()
        })
        .await;

    let seen = seen.lock().expect("lock").clone();
    let discord: Vec<_> = seen.iter().filter(|(p, _)| p == "/discord").collect();
    assert_eq!(discord.len(), 1, "discord only listens to failed");
    let hooks: Vec<_> = seen.iter().filter(|(p, _)| p == "/hook").collect();
    assert_eq!(hooks.len(), 2, "empty events default to succeeded + failed");
    assert_eq!(hooks[0].1["deploy_id"], 9);
}
