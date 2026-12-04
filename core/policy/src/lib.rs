//! Authorization decisions for deployer.
//!
//! This crate is the **only** place that decides whether a caller may act on a
//! project/environment. It is pure: no I/O, no clock (the caller passes `now`), so
//! every decision is deterministic and unit-testable.
//!
//! Token *authentication* (signature, issuer key) happens in `deployer-oidc`, which
//! hands verified [`Claims`] to [`authorize`]. Time-based claims are checked again
//! here so that the decision never depends on how the token was verified.

mod claims;

pub use claims::Claims;
use deployer_config::{AllowRule, Config, Issuer, Name};

/// Tolerated clock skew between deployer and the token issuer, in seconds.
pub const CLOCK_SKEW_SECS: u64 = 30;

/// What the caller wants to do.
#[derive(Debug, Clone, Copy)]
pub enum Action<'a> {
    /// Deploy `version` (as requested, before resolution to a digest).
    Deploy { version: &'a str },
    /// Read deploy status and history.
    Read,
}

/// A positive decision. Carries the canonical names from the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub project: Name,
    pub environment: Name,
    /// Name of the issuer (from `issuers`) that matched.
    pub issuer: Name,
    /// Index of the matching rule in the environment's `allow` list.
    pub rule: usize,
}

/// Why a request was denied. Meant for logs and audit, not for the caller.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    #[error("token issuer {0:?} is not configured")]
    UnknownIssuer(String),
    #[error("token expired")]
    Expired,
    #[error("token not valid yet")]
    NotYetValid,
    #[error("token issued in the future")]
    IssuedInFuture,
    #[error("token too old: issued {age_secs}s ago, maximum {max_secs}s")]
    TooOld { age_secs: u64, max_secs: u64 },
    #[error("unknown project {0:?}")]
    UnknownProject(String),
    #[error("unknown environment {0:?}")]
    UnknownEnvironment(String),
    #[error("version {0:?} does not match the project's version pattern")]
    InvalidVersion(String),
    #[error("no allow rule matches the token")]
    NoMatchingRule,
}

/// Decides whether the holder of `claims` may perform `action` on
/// `project`/`environment` at time `now` (seconds since the Unix epoch).
pub fn authorize(
    config: &Config,
    claims: &Claims,
    project: &str,
    environment: &str,
    action: Action<'_>,
    now: u64,
) -> Result<Grant, Denial> {
    let (issuer_name, issuer) = config
        .issuers
        .iter()
        .find(|(_, issuer)| issuer.url == claims.iss)
        .ok_or_else(|| Denial::UnknownIssuer(claims.iss.clone()))?;

    check_time(claims, issuer, now)?;

    let (project_name, project_config) = config
        .projects
        .get_key_value(project)
        .ok_or_else(|| Denial::UnknownProject(project.to_owned()))?;
    let (env_name, env_config) = project_config
        .environments
        .get_key_value(environment)
        .ok_or_else(|| Denial::UnknownEnvironment(environment.to_owned()))?;

    if let Action::Deploy { version } = action
        && !project_config.artifact.version_pattern.is_match(version)
    {
        return Err(Denial::InvalidVersion(version.to_owned()));
    }

    let rule = env_config
        .allow
        .iter()
        .position(|rule| rule.issuer == *issuer_name && rule_matches(rule, claims))
        .ok_or(Denial::NoMatchingRule)?;

    Ok(Grant {
        project: project_name.clone(),
        environment: env_name.clone(),
        issuer: issuer_name.clone(),
        rule,
    })
}

fn check_time(claims: &Claims, issuer: &Issuer, now: u64) -> Result<(), Denial> {
    if now >= claims.exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(Denial::Expired);
    }
    if let Some(nbf) = claims.nbf
        && now.saturating_add(CLOCK_SKEW_SECS) < nbf
    {
        return Err(Denial::NotYetValid);
    }
    if claims.iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(Denial::IssuedInFuture);
    }
    let age_secs = now.saturating_sub(claims.iat);
    if age_secs > issuer.max_token_age_secs {
        return Err(Denial::TooOld {
            age_secs,
            max_secs: issuer.max_token_age_secs,
        });
    }
    Ok(())
}

/// Exact match only: `aud` must contain the rule's audience and every configured
/// claim must be present as a JSON string with exactly the configured value.
fn rule_matches(rule: &AllowRule, claims: &Claims) -> bool {
    claims.aud.iter().any(|aud| *aud == rule.audience)
        && rule.claims.iter().all(|(name, expected)| {
            claims
                .extra
                .get(name)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|actual| actual == expected)
        })
}
