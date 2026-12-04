//! Configuration schema v0. Every struct rejects unknown fields so that typos
//! (e.g. `alow:`) fail loudly instead of silently weakening a rule.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::types::{Name, VersionPattern};

/// Default maximum age of an OIDC token, measured from its `iat` claim.
const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 300;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    /// Trusted OIDC issuers, referenced by name from allow rules.
    pub issuers: BTreeMap<Name, Issuer>,
    pub projects: BTreeMap<Name, Project>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the HTTP API listens on.
    pub listen: SocketAddr,
    /// SQLite database holding the audit log and deploy history.
    pub database: PathBuf,
    /// Absolute path of the `cosign` binary. Never looked up through `PATH`.
    pub cosign_binary: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    /// Issuer URL; must equal the token's `iss` claim. `https://` only.
    pub url: String,
    /// Tokens whose `iat` is older than this are rejected.
    #[serde(default = "default_max_token_age_secs")]
    pub max_token_age_secs: u64,
}

fn default_max_token_age_secs() -> u64 {
    DEFAULT_MAX_TOKEN_AGE_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub artifact: Artifact,
    pub environments: BTreeMap<Name, Environment>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// OCI repository, without tag or digest (e.g. `ghcr.io/owner/app`).
    pub image: String,
    pub version_pattern: VersionPattern,
    pub cosign: CosignIdentity,
}

/// Who must have signed the artifact (keyless cosign verification).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignIdentity {
    /// Exact certificate identity (`--certificate-identity`).
    pub identity: String,
    /// Exact certificate OIDC issuer (`--certificate-oidc-issuer`). `https://` only.
    pub issuer: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// A request is authorized if it matches at least one rule.
    pub allow: Vec<AllowRule>,
    pub target: Target,
}

/// One authorization rule. Every field must match exactly; there are no wildcards.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Name of an entry in `issuers`.
    pub issuer: Name,
    /// Required `aud` claim.
    pub audience: String,
    /// Additional claims that must be present with exactly these string values.
    /// Must include `sub`: issuer and audience alone do not identify a caller,
    /// since any GitHub repository can request a token for any audience.
    pub claims: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// Run a fixed command on a remote host over SSH. The destination should pin the
    /// key to its deploy script with `command=` in `authorized_keys`.
    Ssh {
        host: String,
        user: String,
        #[serde(default)]
        port: Option<u16>,
        /// Fixed argv; the digest and version are appended as validated arguments.
        command: Vec<String>,
    },
    /// `docker compose pull` / `up -d` on this host, pinned to the digest.
    Compose {
        /// Absolute path of the compose project directory.
        project_dir: PathBuf,
    },
    /// Sync a verified artifact to an S3 bucket using the host's AWS credentials.
    S3 {
        bucket: String,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        cloudfront_distribution_id: Option<String>,
    },
    /// Escape hatch: run a fixed local program; the digest and version are
    /// appended as validated arguments.
    Script {
        /// Fixed argv; the first element must be an absolute path.
        command: Vec<String>,
    },
}
