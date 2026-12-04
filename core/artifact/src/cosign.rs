//! Keyless signature verification by running the `cosign` binary.
//!
//! The binary is spawned directly with an argument list (never through a shell),
//! with a scrubbed environment, no stdin and a timeout.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::{ArtifactError, CosignIdentity, Digest, SignatureVerifier, pinned_reference};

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

pub struct CosignVerifier {
    binary: PathBuf,
    timeout: Duration,
}

impl CosignVerifier {
    /// `binary` must be an absolute path (enforced by config validation).
    pub fn new(binary: PathBuf, timeout: Duration) -> Self {
        Self { binary, timeout }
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
