//! Keyless signature verification by running the `cosign` binary.
//!
//! The binary is spawned directly with an argument list (never through a shell),
//! with a scrubbed environment, no stdin and a timeout.

use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::process::Command;

use crate::{
    ArtifactError, CosignIdentity, Digest, RegistryCredentials, SignatureVerifier, pinned_reference,
};

/// Environment variables passed through to cosign; everything else is dropped.
const ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "PATH",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "DOCKER_CONFIG",
    "TUF_ROOT",
    "SIGSTORE_ROOT_FILE",
];
/// At most this much of cosign's stderr is kept for error messages.
const MAX_STDERR_BYTES: usize = 4096;

static DOCKER_CONFIG_SEQ: AtomicU64 = AtomicU64::new(1);

/// Ephemeral `DOCKER_CONFIG` directory (`0700`) holding a `0600` `config.json`.
/// Deleted automatically when dropped.
struct TempDockerConfig {
    dir: PathBuf,
}

impl TempDockerConfig {
    fn create(config_json: &str) -> Result<Self, std::io::Error> {
        let seq = DOCKER_CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("deployer-cosign-auth-{}-{seq}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&dir)?;

        let file_path = dir.join("config.json");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)?;
        file.write_all(config_json.as_bytes())?;
        Ok(Self { dir })
    }
}

impl Drop for TempDockerConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct CosignVerifier {
    binary: PathBuf,
    timeout: Duration,
    credentials: RegistryCredentials,
}

impl CosignVerifier {
    /// `binary` must be an absolute path (enforced by config validation).
    pub fn new(binary: PathBuf, timeout: Duration) -> Self {
        Self::with_credentials(binary, timeout, RegistryCredentials::default())
    }

    pub fn with_credentials(
        binary: PathBuf,
        timeout: Duration,
        credentials: RegistryCredentials,
    ) -> Self {
        Self {
            binary,
            timeout,
            credentials,
        }
    }

    /// The exact argv passed to cosign, excluding the program itself.
    pub fn args(reference: &str, identity: &CosignIdentity) -> Vec<OsString> {
        [
            "verify",
            "--certificate-identity",
            &identity.identity,
            "--certificate-oidc-issuer",
            &identity.issuer,
            "--",
            reference,
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }
}

impl SignatureVerifier for CosignVerifier {
    async fn verify(
        &self,
        image: &str,
        digest: &Digest,
        identity: &CosignIdentity,
    ) -> Result<(), ArtifactError> {
        let reference = pinned_reference(image, digest);
        let fail = |message: String| ArtifactError::Verification {
            reference: reference.clone(),
            message,
        };

        let temp_auth = match self.credentials.docker_config_json_for_image(image) {
            Some(json) => Some(
                TempDockerConfig::create(&json)
                    .map_err(|e| fail(format!("cannot create temporary DOCKER_CONFIG: {e}")))?,
            ),
            None => None,
        };

        let mut command = Command::new(&self.binary);
        command
            .args(Self::args(&reference, identity))
            .env_clear()
            .envs(
                ENV_ALLOWLIST
                    .iter()
                    .filter_map(|k| std::env::var_os(k).map(|v| (k, v))),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(auth_dir) = &temp_auth {
            command.env("DOCKER_CONFIG", &auth_dir.dir);
        }

        let child = command
            .spawn()
            .map_err(|e| fail(format!("cannot run {}: {e}", self.binary.display())))?;
        let output = tokio::time::timeout(self.timeout, child.wait_with_output())
            .await
            .map_err(|_| fail(format!("timed out after {:?}", self.timeout)))?
            .map_err(|e| fail(e.to_string()))?;

        if output.status.success() {
            tracing::info!(%reference, identity = %identity.identity, "cosign signature verified");
            Ok(())
        } else {
            let stderr = &output.stderr[..output.stderr.len().min(MAX_STDERR_BYTES)];
            Err(fail(format!(
                "cosign exited with {}: {}",
                output.status,
                String::from_utf8_lossy(stderr).trim()
            )))
        }
    }
}
