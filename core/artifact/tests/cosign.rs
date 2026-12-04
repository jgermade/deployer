//! Runs `CosignVerifier` against fake cosign executables.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deployer_artifact::{ArtifactError, CosignIdentity, CosignVerifier, Digest, SignatureVerifier};

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn identity() -> CosignIdentity {
    serde_yaml_ng::from_str(
        "identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main\n\
         issuer: https://token.actions.githubusercontent.com\n",
    )
    .expect("identity")
}

/// Writes an executable fake cosign that records its argv and environment next
/// to itself, prints to stderr and exits with `exit_code` after `sleep_secs`.
fn fake_cosign(name: &str, exit_code: i32, sleep_secs: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "deployer-cosign-test-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("cosign");
    let script = format!(
        "#!/bin/sh\n\
         for a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$0.args\"\n\
         env > \"$0.env\"\n\
         sleep {sleep_secs}\n\
         echo 'no matching signatures' >&2\n\
         exit {exit_code}\n"
    );
    std::fs::write(&path, script).expect("write fake cosign");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn recorded(path: &Path, ext: &str) -> String {
    std::fs::read_to_string(path.with_extension(ext)).expect("recorded output")
}

fn digest() -> Digest {
    Digest::parse(DIGEST).expect("digest")
}

static SCRIPT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn successful_verification_passes_exact_argv() {
    let _guard = SCRIPT_LOCK.lock().await;
    let binary = fake_cosign("ok", 0, 0);
    let verifier = CosignVerifier::new(binary.clone(), Duration::from_secs(10));
    verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect("verified");

    let args: Vec<String> = recorded(&binary, "args")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        args,
        [
            "verify",
            "--certificate-identity",
            "https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main",
            "--certificate-oidc-issuer",
            "https://token.actions.githubusercontent.com",
            "--",
            &format!("ghcr.io/owner/app@{DIGEST}"),
        ]
    );
}

#[tokio::test]
async fn environment_is_scrubbed() {
    let _guard = SCRIPT_LOCK.lock().await;
    let binary = fake_cosign("env", 0, 0);
    let verifier = CosignVerifier::new(binary.clone(), Duration::from_secs(10));
    verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect("verified");
    let env = recorded(&binary, "env");
    // Cargo sets this for every test process; it must not leak into cosign.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    assert!(!env.contains("CARGO_MANIFEST_DIR"), "{env}");
}

#[tokio::test]
async fn failed_verification_is_an_error_with_stderr() {
    let _guard = SCRIPT_LOCK.lock().await;
    let binary = fake_cosign("fail", 1, 0);
    let verifier = CosignVerifier::new(binary, Duration::from_secs(10));
    let err = verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect_err("unsigned");
    match err {
        ArtifactError::Verification { reference, message } => {
            assert_eq!(reference, format!("ghcr.io/owner/app@{DIGEST}"));
            assert!(message.contains("no matching signatures"), "{message}");
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn slow_verification_times_out() {
    let _guard = SCRIPT_LOCK.lock().await;
    let binary = fake_cosign("slow", 0, 5);
    let verifier = CosignVerifier::new(binary, Duration::from_millis(200));
    let err = verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect_err("timeout");
    assert!(err.to_string().contains("timed out"), "{err}");
}

#[tokio::test]
async fn missing_binary_is_an_error() {
    let verifier =
        CosignVerifier::new(PathBuf::from("/nonexistent/cosign"), Duration::from_secs(1));
    let err = verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect_err("missing");
    assert!(matches!(err, ArtifactError::Verification { .. }), "{err}");
}

#[tokio::test]
async fn private_registry_passes_ephemeral_docker_config_and_cleans_up() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    use deployer_artifact::RegistryCredentials;
    use deployer_config::RegistryAuthConfig;

    let _guard = SCRIPT_LOCK.lock().await;

    let mut configs = BTreeMap::new();
    configs.insert(
        "ghcr.io".to_owned(),
        RegistryAuthConfig {
            username: Some("my-bot".to_owned()),
            username_env: None,
            password_env: "GHCR_TOKEN".to_owned(),
        },
    );
    let creds = RegistryCredentials::from_config_with_env(&configs, |name| {
        (name == "GHCR_TOKEN").then(|| "s3cr3t-token".to_owned())
    })
    .expect("creds");

    // Debug output must never leak the password.
    let debug = format!("{creds:?}");
    assert!(debug.contains("ghcr.io"), "{debug}");
    assert!(!debug.contains("s3cr3t-token"), "{debug}");

    // Fake cosign that copies $DOCKER_CONFIG/config.json and prints $DOCKER_CONFIG path.
    let dir =
        std::env::temp_dir().join(format!("deployer-cosign-auth-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let binary = dir.join("cosign");
    let captured_json = dir.join("captured.json");
    let captured_path = dir.join("captured.path");
    let script = format!(
        "#!/bin/sh\n\
         printf '%s' \"$DOCKER_CONFIG\" > '{}'\n\
         cp \"$DOCKER_CONFIG/config.json\" '{}'\n\
         exit 0\n",
        captured_path.display(),
        captured_json.display()
    );
    std::fs::write(&binary, script).expect("write fake cosign");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let verifier = CosignVerifier::with_credentials(binary, Duration::from_secs(10), creds);
    verifier
        .verify("ghcr.io/owner/app", &digest(), &identity())
        .await
        .expect("verified");

    let json_text = std::fs::read_to_string(&captured_json).expect("captured json");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    // base64("my-bot:s3cr3t-token") == "bXktYm90OnMzY3IzdC10b2tlbg=="
    assert_eq!(
        parsed["auths"]["ghcr.io"]["auth"],
        "bXktYm90OnMzY3IzdC10b2tlbg=="
    );

    // The ephemeral DOCKER_CONFIG directory must be removed once verify() returns.
    let temp_dir_path = std::fs::read_to_string(&captured_path).expect("captured path");
    assert!(
        !std::path::Path::new(&temp_dir_path).exists(),
        "ephemeral DOCKER_CONFIG {temp_dir_path} was not cleaned up"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
