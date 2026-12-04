//! Artifact handling for deployer: resolve a version tag to an immutable digest
//! once, then verify the cosign signature *of that digest*. Everything after
//! resolution works with the digest only.

mod cosign;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::LazyLock;

use base64::Engine as _;
use deployer_config::RegistryAuthConfig;
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use regex::Regex;
use serde_json::json;

pub use cosign::CosignVerifier;
pub use deployer_config::CosignIdentity;

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error("invalid image {0:?}")]
    InvalidImage(String),
    #[error("cannot resolve {reference}: {message}")]
    Resolve { reference: String, message: String },
    #[error("registry returned an invalid digest {0:?}")]
    InvalidDigest(String),
    #[error("signature verification failed for {reference}: {message}")]
    Verification { reference: String, message: String },
}

#[derive(Clone)]
struct BasicCredential {
    username: String,
    password: String,
}

/// Resolved credentials for private OCI registries, keyed by registry `host[:port]`.
///
/// Implements a custom [`fmt::Debug`] that redacts passwords so secrets can
/// never leak into logs.
#[derive(Clone, Default)]
pub struct RegistryCredentials {
    entries: BTreeMap<String, BasicCredential>,
}

impl fmt::Debug for RegistryCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryCredentials")
            .field("registries", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl RegistryCredentials {
    /// Resolves registry credentials from validated configuration using process
    /// environment variables.
    pub fn from_config(configs: &BTreeMap<String, RegistryAuthConfig>) -> Result<Self, String> {
        Self::from_config_with_env(configs, |name| std::env::var(name).ok())
    }

    /// Resolves registry credentials using a custom environment lookup (useful for tests).
    pub fn from_config_with_env<F>(
        configs: &BTreeMap<String, RegistryAuthConfig>,
        mut env_lookup: F,
    ) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut entries = BTreeMap::new();
        for (registry, cfg) in configs {
            let username = match (&cfg.username, &cfg.username_env) {
                (Some(u), None) => u.clone(),
                (None, Some(var)) => {
                    let val = env_lookup(var).ok_or_else(|| {
                        format!(
                            "registry {registry:?} username environment variable {var:?} is not set"
                        )
                    })?;
                    if val.trim().is_empty()
                        || val.contains(':')
                        || val.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "registry {registry:?} username environment variable {var:?} is invalid"
                        ));
                    }
                    val
                }
                _ => {
                    return Err(format!(
                        "registry {registry:?} must configure exactly one of username or username_env"
                    ));
                }
            };
            let password = env_lookup(&cfg.password_env).ok_or_else(|| {
                format!(
                    "registry {registry:?} password environment variable {:?} is not set",
                    cfg.password_env
                )
            })?;
            if password.is_empty() {
                return Err(format!(
                    "registry {registry:?} password environment variable {:?} is empty",
                    cfg.password_env
                ));
            }
            entries.insert(registry.clone(), BasicCredential { username, password });
        }
        Ok(Self { entries })
    }

    /// Number of configured private registries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `RegistryAuth::Basic` if `registry` is configured, or `Anonymous`.
    pub fn auth_for_registry(&self, registry: &str) -> RegistryAuth {
        match self.entries.get(registry) {
            Some(cred) => RegistryAuth::Basic(cred.username.clone(), cred.password.clone()),
            None => RegistryAuth::Anonymous,
        }
    }

    /// Builds a minimal Docker `config.json` containing credentials for `image`'s
    /// registry, if configured.
    pub(crate) fn docker_config_json_for_image(&self, image: &str) -> Option<String> {
        let (registry, _) = split_image(image).ok()?;
        let cred = self.entries.get(registry)?;
        let raw = format!("{}:{}", cred.username, cred.password);
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        Some(
            json!({
                "auths": {
                    registry: {
                        "auth": encoded
                    }
                }
            })
            .to_string(),
        )
    }
}

static DIGEST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\Asha256:[0-9a-f]{64}\z").expect("static regex is valid"));

/// An immutable content digest (`sha256:<64 hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest(String);

impl Digest {
    pub fn parse(value: &str) -> Result<Self, ArtifactError> {
        if DIGEST_RE.is_match(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(ArtifactError::InvalidDigest(value.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `registry/repository@digest`, the only form passed to verifiers and targets.
pub fn pinned_reference(image: &str, digest: &Digest) -> String {
    format!("{image}@{digest}")
}

/// Splits a validated image (`registry/path`) into registry and repository.
fn split_image(image: &str) -> Result<(&str, &str), ArtifactError> {
    image
        .split_once('/')
        .filter(|(registry, repository)| !registry.is_empty() && !repository.is_empty())
        .ok_or_else(|| ArtifactError::InvalidImage(image.to_owned()))
}

/// Resolves a tag to the digest it points to right now.
pub trait Resolver: Send + Sync {
    fn resolve(
        &self,
        image: &str,
        tag: &str,
    ) -> impl Future<Output = Result<Digest, ArtifactError>> + Send;
}

/// Verifies that a digest is signed by the expected identity.
pub trait SignatureVerifier: Send + Sync {
    fn verify(
        &self,
        image: &str,
        digest: &Digest,
        identity: &CosignIdentity,
    ) -> impl Future<Output = Result<(), ArtifactError>> + Send;
}

/// Resolves tags with the OCI distribution API (using configured registry
/// credentials when present, or anonymous access otherwise).
pub struct OciResolver {
    client: Client,
    credentials: RegistryCredentials,
}

impl OciResolver {
    pub fn new() -> Self {
        Self::with_credentials(RegistryCredentials::default())
    }

    pub fn with_credentials(credentials: RegistryCredentials) -> Self {
        let config = oci_client::client::ClientConfig {
            connect_timeout: Some(std::time::Duration::from_secs(10)),
            read_timeout: Some(std::time::Duration::from_secs(30)),
            ..Default::default()
        };
        Self {
            client: Client::new(config),
            credentials,
        }
    }
}

impl Default for OciResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver for OciResolver {
    async fn resolve(&self, image: &str, tag: &str) -> Result<Digest, ArtifactError> {
        let (registry, repository) = split_image(image)?;
        let reference = Reference::with_tag(registry.into(), repository.into(), tag.into());
        let auth = self.credentials.auth_for_registry(registry);
        let digest = self
            .client
            .fetch_manifest_digest(&reference, &auth)
            .await
            .map_err(|e| ArtifactError::Resolve {
                reference: format!("{image}:{tag}"),
                message: e.to_string(),
            })?;
        Digest::parse(&digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn digest_parsing() {
        let digest = Digest::parse(&format!("sha256:{HEX}")).expect("valid");
        assert_eq!(digest.as_str(), format!("sha256:{HEX}"));
        for bad in [
            "",
            HEX,
            "sha256:",
            "sha512:abc",
            &format!("sha256:{}", HEX.to_uppercase()),
            &format!("sha256:{HEX}0"),
            &format!("sha256:{HEX}\n"),
            &format!(" sha256:{HEX}"),
        ] {
            assert!(Digest::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pinned_reference_uses_digest() {
        let digest = Digest::parse(&format!("sha256:{HEX}")).expect("valid");
        assert_eq!(
            pinned_reference("ghcr.io/owner/app", &digest),
            format!("ghcr.io/owner/app@sha256:{HEX}")
        );
    }

    #[test]
    fn image_splitting() {
        assert_eq!(
            split_image("ghcr.io/owner/app").expect("valid"),
            ("ghcr.io", "owner/app")
        );
        assert_eq!(
            split_image("localhost:5000/app").expect("valid"),
            ("localhost:5000", "app")
        );
        for bad in ["app", "/app", "ghcr.io/"] {
            assert!(split_image(bad).is_err(), "{bad}");
        }
    }
}
