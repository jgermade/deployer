//! Artifact handling for deployer: resolve a version tag to an immutable digest
//! once, then verify the cosign signature *of that digest*. Everything after
//! resolution works with the digest only.

mod cosign;

use std::fmt;
use std::future::Future;
use std::sync::LazyLock;

use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use regex::Regex;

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

/// Resolves tags with the OCI distribution API (anonymous pull access).
pub struct OciResolver {
    client: Client,
}

impl OciResolver {
    pub fn new() -> Self {
        let config = oci_client::client::ClientConfig {
            connect_timeout: Some(std::time::Duration::from_secs(10)),
            read_timeout: Some(std::time::Duration::from_secs(30)),
            ..Default::default()
        };
        Self {
            client: Client::new(config),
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
        let digest = self
            .client
            .fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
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
