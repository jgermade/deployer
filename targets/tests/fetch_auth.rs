//! HTTPS fetch with a stored access token: sent as a bearer token to the
//! configured origin, never to another origin a redirect leads to.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use deployer_config::{SecretRef, SecretValue};
use deployer_targets::fetch::fetch_archive;
use deployer_targets::{FetchSource, TriggerContext};

type Seen = Arc<Mutex<Vec<Option<String>>>>;

fn auth(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Serves `/a.tgz` (or redirects it to `redirect_to`), recording the
/// Authorization header of every request.
async fn server(redirect_to: Option<String>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/a.tgz",
        get(move |headers: HeaderMap| {
            log.lock().expect("lock").push(auth(&headers));
            let redirect_to = redirect_to.clone();
            async move {
                match redirect_to {
                    Some(to) => (StatusCode::FOUND, [(header::LOCATION, to)]).into_response(),
                    None => (StatusCode::OK, b"archive".to_vec()).into_response(),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), seen)
}

fn source(url: String, token: Option<&str>) -> FetchSource {
    FetchSource::Https {
        url_template: url,
        expected_sha256: None,
        auth_token: Some(SecretRef {
            name: "artifact-token".into(),
            value: token.map(SecretValue::new),
        }),
    }
}

fn ctx() -> TriggerContext {
    TriggerContext {
        kind: "manual".into(),
        tag: None,
        branch: None,
        sha: None,
        repo: None,
    }
}

#[tokio::test]
async fn token_reaches_the_origin_but_not_a_redirect_to_another_origin() {
    let (other, other_seen) = server(None).await;
    let (origin, origin_seen) = server(Some(format!("{other}/a.tgz"))).await;

    let fetched = fetch_archive(
        &source(format!("{origin}/a.tgz"), Some("tok-123")),
        &ctx(),
        "v1",
    )
    .await
    .expect("fetched through the redirect");
    assert_eq!(fetched.files[0].bytes, b"archive");
    assert_eq!(
        origin_seen.lock().expect("lock").as_slice(),
        [Some("Bearer tok-123".to_owned())]
    );
    assert_eq!(other_seen.lock().expect("lock").as_slice(), [None]);
}

#[tokio::test]
async fn a_missing_secret_fails_before_any_request() {
    let (origin, seen) = server(None).await;
    let err = fetch_archive(&source(format!("{origin}/a.tgz"), None), &ctx(), "v1")
        .await
        .expect_err("must fail");
    assert!(err.contains("\"artifact-token\" does not exist"), "{err}");
    assert!(seen.lock().expect("lock").is_empty());
}
