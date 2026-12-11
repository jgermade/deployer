//! Waiting for a GitHub Release asset that is not uploaded yet (HTTP 404).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use deployer_targets::fetch::fetch_archive;
use deployer_targets::{FetchSource, TriggerContext};

const PATH: &str = "/acme/site/releases/download/v1.0.0/site.zip";

/// Serves `status_until` for the first `missing` requests, then the asset.
async fn server(missing: usize, status_until: StatusCode) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        PATH,
        get(move || {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if n < missing {
                    (status_until, Vec::new())
                } else {
                    (StatusCode::OK, b"asset".to_vec())
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), hits)
}

fn source(base_url: String, asset_wait_secs: u64) -> FetchSource {
    FetchSource::GitHubRelease {
        repo: "acme/site".into(),
        asset_template: "site.zip".into(),
        base_url: Some(base_url),
        expected_sha256: None,
        asset_wait_secs,
    }
}

fn ctx() -> TriggerContext {
    TriggerContext {
        kind: "github_release".into(),
        tag: Some("v1.0.0".into()),
        branch: None,
        sha: None,
        repo: Some("acme/site".into()),
    }
}

#[tokio::test]
async fn a_missing_asset_is_retried_until_it_appears() {
    let (base, hits) = server(1, StatusCode::NOT_FOUND).await;
    let started = Instant::now();
    let fetched = fetch_archive(&source(base, 10), &ctx(), "v1.0.0")
        .await
        .expect("asset appears on the second try");
    assert_eq!(fetched.files[0].bytes, b"asset");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "backs off first"
    );
}

#[tokio::test]
async fn without_a_wait_a_missing_asset_fails_at_once() {
    let (base, hits) = server(1, StatusCode::NOT_FOUND).await;
    let err = fetch_archive(&source(base, 0), &ctx(), "v1.0.0")
        .await
        .expect_err("no wait configured");
    assert!(err.contains("HTTP 404"), "{err}");
    assert!(!err.contains("after waiting"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_wait_is_bounded() {
    let (base, hits) = server(usize::MAX, StatusCode::NOT_FOUND).await;
    let started = Instant::now();
    let err = fetch_archive(&source(base, 2), &ctx(), "v1.0.0")
        .await
        .expect_err("never uploaded");
    assert!(err.contains("after waiting"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(hits.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn other_errors_are_not_retried() {
    let (base, hits) = server(usize::MAX, StatusCode::FORBIDDEN).await;
    let err = fetch_archive(&source(base, 10), &ctx(), "v1.0.0")
        .await
        .expect_err("forbidden");
    assert!(err.contains("HTTP 403"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
