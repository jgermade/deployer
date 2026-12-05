//! Real-environment smoke tests for OCI tag resolution.
//!
//! Run explicitly with:
//! `cargo test -p deployer-artifact --test smoke -- --ignored --nocapture`

use deployer_artifact::{OciResolver, Resolver};

#[tokio::test]
#[ignore = "requires live network access to ghcr.io"]
async fn ghcr_anonymous_tag_resolution() {
    let resolver = OciResolver::new();
    let digest = resolver
        .resolve("ghcr.io/linuxcontainers/alpine", "latest")
        .await
        .expect("resolve public ghcr.io tag");
    assert!(
        digest.as_str().starts_with("sha256:"),
        "expected sha256 digest, got {}",
        digest.as_str()
    );
    assert_eq!(digest.as_str().len(), 7 + 64);
}
