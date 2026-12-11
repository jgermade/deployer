//! Configuration schema (v0), loading and validation for deployer.
//!
//! The configuration is the only place where *how* a deploy happens is described.
//! Deploy requests only name a project, an environment and a version.
//!
//! Loading is two-step: [`serde`] parses the YAML into typed structures (rejecting
//! unknown fields and malformed names, patterns and hosts), then [`Config::validate`]
//! checks cross-field rules and reports every problem it finds at once.

mod schema;
mod source;
mod types;
mod validate;

use std::fmt;
use std::path::{Path, PathBuf};

pub use schema::{
    AdminConfig, AdminRole, AllowRule, Artifact, Config, CosignIdentity, DEFAULT_TELEGRAM_API_BASE,
    Environment, GitHubAppConfig, GitHubDeploymentRule, Issuer, Notification, NotificationEvent,
    Project, RegistryAuthConfig, S3Acl, SecretRef, SecretValue, ServerConfig, SmtpConfig, SmtpTls,
    Target, default_no_cache,
};
pub use source::project_sources;
pub use types::{Name, VersionPattern};
pub use validate::{is_valid_email, is_valid_host, sub_pattern_error};

/// A single cross-field validation failure, located by its path in the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// Every failure that can happen while loading a configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Parse(#[from] serde_yaml_ng::Error),
    #[error("invalid configuration:\n{}", format_errors(.0))]
    Invalid(Vec<ValidationError>),
}

fn format_errors(errors: &[ValidationError]) -> String {
    errors
        .iter()
        .map(|e| format!("  - {e}"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl Config {
    /// Parses and validates a configuration from YAML text.
    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let config: Config = serde_yaml_ng::from_str(text)?;
        let errors = config.validate();
        if errors.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError::Invalid(errors))
        }
    }

    /// Reads, parses and validates a configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_yaml(&text)
    }
}
