//! Token verification against an in-memory JWKS source.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use deployer_config::Config;
use deployer_oidc::{JwksFetcher, OidcError, TokenVerifier};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

const ISS: &str = "https://token.actions.githubusercontent.com";
const AUD: &str = "https://deploy.example.com";
const KEY_A: &[u8] = include_bytes!("fixtures/test-only-rsa-a.der");
const KEY_B: &[u8] = include_bytes!("fixtures/test-only-rsa-b.der");
const JWK_A: &str = include_str!("fixtures/test-only-rsa-a.jwk.json");
const JWK_B: &str = include_str!("fixtures/test-only-rsa-b.jwk.json");

const CONFIG: &str = r#"
server:
  listen: 127.0.0.1:8080
  database: /tmp/deployer.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
  unused:
    url: https://unused.example.com
projects:
  app:
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      prod:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:prod
        target:
          type: compose
          project_dir: /srv/app
"#;

/// In-memory JWKS whose contents tests can change, counting fetches.
#[derive(Default)]
struct FakeFetcher {
    keys: Mutex<Option<Vec<Jwk>>>,
    fetches: AtomicUsize,
}

impl FakeFetcher {
    fn with(keys: &[&str]) -> Self {
        let fetcher = Self::default();
        fetcher.set(keys);
        fetcher
    }

    fn set(&self, keys: &[&str]) {
        let keys = keys
            .iter()
            .map(|k| serde_json::from_str(k).expect("valid jwk"))
            .collect();
        *self.keys.lock().expect("lock") = Some(keys);
    }

    fn fail(&self) {
        *self.keys.lock().expect("lock") = None;
    }

    fn count(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

impl JwksFetcher for &FakeFetcher {
    async fn fetch(&self, issuer_url: &str) -> Result<JwkSet, OidcError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        match self.keys.lock().expect("lock").clone() {
            Some(keys) => Ok(JwkSet { keys }),
            None => Err(OidcError::Fetch {
                issuer: issuer_url.into(),
                message: "unavailable".into(),
            }),
        }
    }
}

fn verifier(fetcher: &FakeFetcher) -> TokenVerifier<&FakeFetcher> {
    TokenVerifier::new(&Config::from_yaml(CONFIG).expect("config"), fetcher)
}

fn now() -> u64 {
    jsonwebtoken::get_current_timestamp()
}

fn claims() -> Value {
    json!({
        "iss": ISS,
        "aud": AUD,
        "sub": "repo:owner/app:environment:prod",
        "iat": now(),
        "nbf": now(),
        "exp": now() + 300,
        "jti": "token-1",
    })
}

fn sign(claims: &Value, der: &[u8], kid: Option<&str>, alg: Algorithm) -> String {
    let mut header = Header::new(alg);
    header.kid = kid.map(str::to_owned);
    let key = EncodingKey::from_rsa_der(der);
    jsonwebtoken::encode(&header, claims, &key).expect("signed")
}

fn token_a(claims: &Value) -> String {
    sign(claims, KEY_A, Some("test-key-a"), Algorithm::RS256)
}

#[tokio::test]
async fn valid_token_is_accepted() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let claims = verifier(&fetcher)
        .verify(&token_a(&claims()))
        .await
        .expect("valid");
    assert_eq!(claims.iss, ISS);
    assert_eq!(claims.subject(), Some("repo:owner/app:environment:prod"));
    assert_eq!(claims.jti.as_deref(), Some("token-1"));
}

#[tokio::test]
async fn keys_are_cached() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let verifier = verifier(&fetcher);
    for _ in 0..3 {
        verifier.verify(&token_a(&claims())).await.expect("valid");
    }
    assert_eq!(fetcher.count(), 1);
}

#[tokio::test]
async fn signature_from_another_key_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let forged = sign(&claims(), KEY_B, Some("test-key-a"), Algorithm::RS256);
    let err = verifier(&fetcher)
        .verify(&forged)
        .await
        .expect_err("forged");
    assert!(matches!(err, OidcError::Invalid(_)), "{err}");
}

#[tokio::test]
async fn tampered_payload_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let token = token_a(&claims());
    let mut other = claims();
    other["sub"] = json!("repo:attacker/app:environment:prod");
    let other = token_a(&other);
    // Header and signature from one token, payload from another.
    let parts: Vec<&str> = token.split('.').collect();
    let payload = other.split('.').nth(1).expect("payload");
    let spliced = format!("{}.{}.{}", parts[0], payload, parts[2]);
    assert!(verifier(&fetcher).verify(&spliced).await.is_err());
}

#[tokio::test]
async fn rotated_key_triggers_one_refresh() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let verifier = verifier(&fetcher);
    verifier.verify(&token_a(&claims())).await.expect("valid");

    // The issuer rotates to key B, but the cache is younger than the minimum
    // refresh interval: the unknown kid is rejected without a new fetch.
    fetcher.set(&[JWK_A, JWK_B]);
    let token_b = sign(&claims(), KEY_B, Some("test-key-b"), Algorithm::RS256);
    let err = verifier.verify(&token_b).await.expect_err("rate limited");
    assert!(matches!(err, OidcError::UnknownKey { .. }), "{err}");
    assert_eq!(fetcher.count(), 1);
}

#[tokio::test]
async fn unknown_kid_on_first_use_is_rejected_after_fetch() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let token = sign(&claims(), KEY_B, Some("test-key-b"), Algorithm::RS256);
    let err = verifier(&fetcher)
        .verify(&token)
        .await
        .expect_err("unknown");
    assert!(matches!(err, OidcError::UnknownKey { .. }), "{err}");
}

#[tokio::test]
async fn second_key_in_set_is_usable() {
    let fetcher = FakeFetcher::with(&[JWK_A, JWK_B]);
    let token = sign(&claims(), KEY_B, Some("test-key-b"), Algorithm::RS256);
    verifier(&fetcher).verify(&token).await.expect("valid");
}

#[tokio::test]
async fn fetch_failure_without_cache_is_an_error() {
    let fetcher = FakeFetcher::default();
    fetcher.fail();
    let err = verifier(&fetcher)
        .verify(&token_a(&claims()))
        .await
        .expect_err("no keys");
    assert!(matches!(err, OidcError::Fetch { .. }), "{err}");
}

#[tokio::test]
async fn missing_kid_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let token = sign(&claims(), KEY_A, None, Algorithm::RS256);
    let err = verifier(&fetcher).verify(&token).await.expect_err("no kid");
    assert!(matches!(err, OidcError::MissingKeyId), "{err}");
}

#[tokio::test]
async fn symmetric_algorithms_are_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key-a".into());
    // Classic confusion attack: HMAC keyed with the issuer's public key.
    let token = jsonwebtoken::encode(
        &header,
        &claims(),
        &EncodingKey::from_secret(JWK_A.as_bytes()).expect("key"),
    )
    .expect("signed");
    let err = verifier(&fetcher).verify(&token).await.expect_err("hs256");
    assert!(
        matches!(err, OidcError::AlgorithmNotAllowed(Algorithm::HS256)),
        "{err}"
    );
}

#[tokio::test]
async fn alg_none_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let token = token_a(&claims());
    let payload = token.split('.').nth(1).expect("payload");
    // {"alg":"none","kid":"test-key-a"}
    let header = "eyJhbGciOiJub25lIiwia2lkIjoidGVzdC1rZXktYSJ9";
    let unsigned = format!("{header}.{payload}.");
    assert!(verifier(&fetcher).verify(&unsigned).await.is_err());
}

#[tokio::test]
async fn key_declared_for_another_algorithm_is_not_used() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    // JWK A declares RS256; a PS256 token must not be verified with it.
    let token = sign(&claims(), KEY_A, Some("test-key-a"), Algorithm::PS256);
    let err = verifier(&fetcher).verify(&token).await.expect_err("alg");
    assert!(matches!(err, OidcError::UnusableKey(_)), "{err}");
}

#[tokio::test]
async fn untrusted_issuer_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let mut c = claims();
    c["iss"] = json!("https://evil.example.com");
    let err = verifier(&fetcher)
        .verify(&token_a(&c))
        .await
        .expect_err("issuer");
    assert!(matches!(err, OidcError::UntrustedIssuer(_)), "{err}");
    assert_eq!(fetcher.count(), 0, "no fetch for untrusted issuers");
}

#[tokio::test]
async fn issuer_without_rules_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let mut c = claims();
    c["iss"] = json!("https://unused.example.com");
    let err = verifier(&fetcher)
        .verify(&token_a(&c))
        .await
        .expect_err("issuer");
    assert!(matches!(err, OidcError::UntrustedIssuer(_)), "{err}");
}

#[tokio::test]
async fn wrong_audience_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let mut c = claims();
    c["aud"] = json!("https://other.example.com");
    let err = verifier(&fetcher)
        .verify(&token_a(&c))
        .await
        .expect_err("aud");
    assert!(matches!(err, OidcError::Invalid(_)), "{err}");
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let mut c = claims();
    c["iat"] = json!(now() - 600);
    c["nbf"] = json!(now() - 600);
    c["exp"] = json!(now() - 120);
    let err = verifier(&fetcher)
        .verify(&token_a(&c))
        .await
        .expect_err("expired");
    assert!(matches!(err, OidcError::Invalid(_)), "{err}");
}

#[tokio::test]
async fn missing_required_claims_are_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    for field in ["iat", "exp", "aud"] {
        let mut c = claims();
        c.as_object_mut().expect("object").remove(field);
        assert!(
            verifier(&fetcher).verify(&token_a(&c)).await.is_err(),
            "missing {field}"
        );
    }
}

#[tokio::test]
async fn oversized_and_garbage_tokens_are_rejected() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let verifier = verifier(&fetcher);
    for token in [
        "",
        "abc",
        "a.b.c",
        &"x".repeat(deployer_oidc::MAX_TOKEN_LEN + 1),
    ] {
        let err = verifier.verify(token).await.expect_err("garbage");
        assert!(matches!(err, OidcError::Malformed(_)), "{err}");
    }
    assert_eq!(fetcher.count(), 0);
}

#[tokio::test(start_paused = true)]
async fn rotated_key_is_picked_up_after_refresh_interval() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let verifier = verifier(&fetcher);
    verifier.verify(&token_a(&claims())).await.expect("valid");

    fetcher.set(&[JWK_B]);
    tokio::time::advance(deployer_oidc::MIN_REFRESH_INTERVAL).await;
    let token_b = sign(&claims(), KEY_B, Some("test-key-b"), Algorithm::RS256);
    verifier
        .verify(&token_b)
        .await
        .expect("rotated key accepted");
    assert_eq!(fetcher.count(), 2);

    // Key A was removed by the issuer, so it is no longer accepted.
    let err = verifier
        .verify(&token_a(&claims()))
        .await
        .expect_err("removed key");
    assert!(matches!(err, OidcError::UnknownKey { .. }), "{err}");
}

#[tokio::test(start_paused = true)]
async fn stale_cache_is_refreshed_and_kept_if_issuer_is_down() {
    let fetcher = FakeFetcher::with(&[JWK_A]);
    let verifier = verifier(&fetcher);
    verifier.verify(&token_a(&claims())).await.expect("valid");

    fetcher.fail();
    tokio::time::advance(deployer_oidc::MAX_CACHE_AGE).await;
    verifier
        .verify(&token_a(&claims()))
        .await
        .expect("previous keys still served");
    assert_eq!(fetcher.count(), 2);

    // A failed attempt is rate limited too: the issuer is not hit on every request.
    verifier.verify(&token_a(&claims())).await.expect("valid");
    assert_eq!(fetcher.count(), 2);
}

#[tokio::test(start_paused = true)]
async fn failed_first_fetch_is_rate_limited() {
    let fetcher = FakeFetcher::default();
    fetcher.fail();
    let verifier = verifier(&fetcher);
    assert!(verifier.verify(&token_a(&claims())).await.is_err());
    assert!(verifier.verify(&token_a(&claims())).await.is_err());
    assert_eq!(fetcher.count(), 1);

    fetcher.set(&[JWK_A]);
    tokio::time::advance(deployer_oidc::MIN_REFRESH_INTERVAL).await;
    verifier
        .verify(&token_a(&claims()))
        .await
        .expect("recovered");
}
