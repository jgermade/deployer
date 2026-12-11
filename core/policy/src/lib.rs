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
use deployer_config::{AdminRole, AllowRule, Config, Issuer, Name};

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

/// `aud` must contain the rule's audience exactly, and every configured claim
/// must be present as a JSON string. Claims match exactly, except `sub`, whose
/// configured value may use `*` (see [`sub_matches`]).
fn rule_matches(rule: &AllowRule, claims: &Claims) -> bool {
    claims.aud.contains(&rule.audience)
        && rule.claims.iter().all(|(name, expected)| {
            claims
                .extra
                .get(name)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|actual| {
                    if name == "sub" {
                        sub_matches(expected, actual)
                    } else {
                        actual == expected
                    }
                })
        })
}

/// Matches a `sub` against a configured pattern. `*` stands for any run of
/// characters (possibly empty) other than `:`, so it never spans segments;
/// everything else is literal. Config validation keeps the first three
/// segments literal (`deployer_config::sub_pattern_error`).
pub fn sub_matches(pattern: &str, actual: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == actual;
    }
    let mut want = pattern.split(':');
    let mut got = actual.split(':');
    loop {
        match (want.next(), got.next()) {
            (None, None) => return true,
            (Some(w), Some(g)) if segment_matches(w, g) => {}
            _ => return false,
        }
    }
}

/// Glob match of one segment (no `:` on either side): `*` is any run of
/// characters, everything else literal.
fn segment_matches(pattern: &str, actual: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = actual.strip_prefix(first) else {
        return false;
    };
    let middle: Vec<&str> = parts.collect();
    let Some((last, middle)) = middle.split_last() else {
        // No `*` in this segment: it must be exact.
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// What an authenticated admin wants to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAction<'a> {
    /// View dashboard, deploy history and denial log.
    ViewDashboard,
    /// List, register, rename or delete the user's own passkeys.
    ManageOwnPasskeys,
    /// Cancel a deploy that is still queued.
    CancelQueuedDeploy {
        project: &'a str,
        environment: &'a str,
    },
    /// Roll back a project/environment to a previously succeeded digest.
    Rollback {
        project: &'a str,
        environment: &'a str,
    },
    /// Manually trigger a deploy of a specific version from the admin panel.
    TriggerDeploy {
        project: &'a str,
        environment: &'a str,
        version: &'a str,
    },
    /// View, add, update roles, or remove admin panel users.
    ManageUsers,
    /// View or update SMTP relay settings.
    ManageSettings,
}

impl AdminAction<'_> {
    /// Minimum role required to perform this action.
    pub fn required_role(self) -> AdminRole {
        match self {
            // TriggerDeploy: the per-project minimum (`Project::manual_dispatch`)
            // is checked once the project is known.
            Self::ViewDashboard | Self::ManageOwnPasskeys | Self::TriggerDeploy { .. } => {
                AdminRole::Member
            }
            Self::CancelQueuedDeploy { .. } | Self::Rollback { .. } => AdminRole::Admin,
            Self::ManageUsers | Self::ManageSettings => AdminRole::Owner,
        }
    }
}

/// Positive decision for an admin action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminGrant {
    /// Canonical lowercase admin email.
    pub email: String,
    /// Role of the authenticated user.
    pub role: AdminRole,
    /// Canonical project name, when the action targets a project/environment.
    pub project: Option<Name>,
    /// Canonical environment name, when the action targets a project/environment.
    pub environment: Option<Name>,
}

/// Why an admin login or action was denied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdminDenial {
    #[error("admin panel is not configured")]
    AdminDisabled,
    #[error("email {0:?} is not an authorized user")]
    UnknownAdmin(String),
    #[error("admin session expired")]
    SessionExpired,
    #[error("role {role:?} cannot perform action requiring {required:?}")]
    InsufficientRole {
        role: AdminRole,
        required: AdminRole,
    },
    #[error("unknown project {0:?}")]
    UnknownProject(String),
    #[error("unknown environment {0:?}")]
    UnknownEnvironment(String),
    #[error("version {0:?} does not match the project's version pattern")]
    InvalidVersion(String),
    #[error("project {0:?} has no manual trigger")]
    ManualDispatchDisabled(String),
}

/// Normalizes an email address for comparison.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Decides whether `email` (with its looked-up `role`, if any) is allowed to
/// initiate or complete an admin panel login.
/// Returns the canonical lowercase email and role on success.
pub fn authorize_admin_login(
    config: &Config,
    email: &str,
    role: Option<AdminRole>,
) -> Result<(String, AdminRole), AdminDenial> {
    if config.admin.is_none() {
        return Err(AdminDenial::AdminDisabled);
    }
    let normalized = normalize_email(email);
    if normalized.is_empty() {
        return Err(AdminDenial::UnknownAdmin(normalized));
    }
    let role = role.ok_or_else(|| AdminDenial::UnknownAdmin(normalized.clone()))?;
    Ok((normalized, role))
}

/// Decides whether an authenticated admin session may perform `action` at time `now`
/// (seconds since the Unix epoch).
pub fn authorize_admin(
    config: &Config,
    email: &str,
    role: Option<AdminRole>,
    session_expires_at: u64,
    action: AdminAction<'_>,
    now: u64,
) -> Result<AdminGrant, AdminDenial> {
    let (canonical_email, role) = authorize_admin_login(config, email, role)?;
    if now >= session_expires_at {
        return Err(AdminDenial::SessionExpired);
    }
    let required = action.required_role();
    if role < required {
        return Err(AdminDenial::InsufficientRole { role, required });
    }

    let (project, environment) = match action {
        AdminAction::ViewDashboard
        | AdminAction::ManageOwnPasskeys
        | AdminAction::ManageUsers
        | AdminAction::ManageSettings => (None, None),
        AdminAction::CancelQueuedDeploy {
            project,
            environment,
        }
        | AdminAction::Rollback {
            project,
            environment,
        } => {
            let (project_name, project_config) = config
                .projects
                .get_key_value(project)
                .ok_or_else(|| AdminDenial::UnknownProject(project.to_owned()))?;
            let (env_name, _) = project_config
                .environments
                .get_key_value(environment)
                .ok_or_else(|| AdminDenial::UnknownEnvironment(environment.to_owned()))?;
            (Some(project_name.clone()), Some(env_name.clone()))
        }
        AdminAction::TriggerDeploy {
            project,
            environment,
            version,
        } => {
            let (project_name, project_config) = config
                .projects
                .get_key_value(project)
                .ok_or_else(|| AdminDenial::UnknownProject(project.to_owned()))?;
            let (env_name, _) = project_config
                .environments
                .get_key_value(environment)
                .ok_or_else(|| AdminDenial::UnknownEnvironment(environment.to_owned()))?;
            let min_role = project_config
                .manual_dispatch
                .ok_or_else(|| AdminDenial::ManualDispatchDisabled(project_name.to_string()))?;
            if role < min_role {
                return Err(AdminDenial::InsufficientRole {
                    role,
                    required: min_role,
                });
            }
            if !project_config.artifact.version_pattern.is_match(version) {
                return Err(AdminDenial::InvalidVersion(version.to_owned()));
            }
            (Some(project_name.clone()), Some(env_name.clone()))
        }
    };

    Ok(AdminGrant {
        email: canonical_email,
        role,
        project,
        environment,
    })
}

/// Verified GitHub `deployment` webhook event metadata handed to policy.
#[derive(Debug, Clone, Copy)]
pub struct GitHubDeploymentEvent<'a> {
    pub repo: &'a str,
    pub environment: &'a str,
    pub git_ref: &'a str,
    pub creator: &'a str,
}

/// Positive decision for a GitHub `deployment` webhook trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubDeploymentGrant {
    pub project: Name,
    pub environment: Name,
    /// Index of the matching rule in `allow_github_deployments`.
    pub rule: usize,
}

/// Why a GitHub `deployment` webhook event was denied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitHubDeploymentDenial {
    #[error("GitHub deployment webhook trigger is not configured")]
    WebhookDisabled,
    #[error("no configured project/environment matches {repo:?} / {environment:?}")]
    UnknownTarget { repo: String, environment: String },
    #[error("ref {0:?} does not match the project's version pattern")]
    InvalidVersion(String),
    #[error("no allow_github_deployments rule matches this deployment event")]
    NoMatchingRule,
}

/// Decides whether a verified GitHub `deployment` webhook event may trigger a deploy.
pub fn authorize_github_deployment(
    config: &Config,
    event: &GitHubDeploymentEvent<'_>,
) -> Result<GitHubDeploymentGrant, GitHubDeploymentDenial> {
    let webhook_enabled = config
        .github
        .as_ref()
        .and_then(|g| g.webhook_secret_env.as_ref())
        .is_some();
    if !webhook_enabled {
        return Err(GitHubDeploymentDenial::WebhookDisabled);
    }

    let matched = config.projects.iter().find_map(|(project_name, project)| {
        let repo = project.github_repo.as_deref()?;
        if !repo.eq_ignore_ascii_case(event.repo) {
            return None;
        }
        project
            .environments
            .iter()
            .find(|(env_name, env)| {
                let effective = env
                    .github_environment
                    .as_deref()
                    .unwrap_or(env_name.as_str());
                effective == event.environment
            })
            .map(|(env_name, env)| (project_name, project, env_name, env))
    });

    let Some((project_name, project, env_name, env)) = matched else {
        return Err(GitHubDeploymentDenial::UnknownTarget {
            repo: event.repo.to_owned(),
            environment: event.environment.to_owned(),
        });
    };

    if !project.artifact.version_pattern.is_match(event.git_ref) {
        return Err(GitHubDeploymentDenial::InvalidVersion(
            event.git_ref.to_owned(),
        ));
    }

    let rule = env
        .allow_github_deployments
        .iter()
        .position(|rule| {
            let creator_ok = rule.creators.is_empty()
                || rule
                    .creators
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(event.creator));
            let ref_ok = rule
                .ref_pattern
                .as_ref()
                .is_none_or(|pat| pat.is_match(event.git_ref));
            creator_ok && ref_ok
        })
        .ok_or(GitHubDeploymentDenial::NoMatchingRule)?;

    Ok(GitHubDeploymentGrant {
        project: project_name.clone(),
        environment: env_name.clone(),
        rule,
    })
}

/// Authorizes a verified GitHub `release` (`published`) or `push` (tag) event
/// against all configured environments of matching `github_repo` projects.
pub fn authorize_github_ref_event(
    config: &Config,
    repo: &str,
    tag: &str,
    actor: &str,
) -> Result<Vec<GitHubDeploymentGrant>, GitHubDeploymentDenial> {
    let webhook_enabled = config
        .github
        .as_ref()
        .and_then(|g| g.webhook_secret_env.as_ref())
        .is_some();
    if !webhook_enabled {
        return Err(GitHubDeploymentDenial::WebhookDisabled);
    }

    let matching_projects: Vec<_> = config
        .projects
        .iter()
        .filter(|(_, p)| {
            p.github_repo
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case(repo))
        })
        .collect();

    if matching_projects.is_empty() {
        return Err(GitHubDeploymentDenial::UnknownTarget {
            repo: repo.to_owned(),
            environment: "*".to_owned(),
        });
    }

    let mut grants = Vec::new();
    let mut version_mismatch = false;
    for (project_name, project) in matching_projects {
        if !project.artifact.version_pattern.is_match(tag) {
            version_mismatch = true;
            continue;
        }
        for (env_name, env) in &project.environments {
            if let Some(rule) = env.allow_github_deployments.iter().position(|rule| {
                let creator_ok = rule.creators.is_empty()
                    || rule
                        .creators
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(actor));
                let ref_ok = rule
                    .ref_pattern
                    .as_ref()
                    .is_none_or(|pat| pat.is_match(tag));
                creator_ok && ref_ok
            }) {
                grants.push(GitHubDeploymentGrant {
                    project: project_name.clone(),
                    environment: env_name.clone(),
                    rule,
                });
            }
        }
    }

    if !grants.is_empty() {
        Ok(grants)
    } else if version_mismatch {
        Err(GitHubDeploymentDenial::InvalidVersion(tag.to_owned()))
    } else {
        Err(GitHubDeploymentDenial::NoMatchingRule)
    }
}

/// Why a verified custom HMAC webhook trigger was denied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CustomWebhookDenial {
    #[error("unknown project {0:?}")]
    UnknownProject(String),
    #[error("unknown environment {0:?}")]
    UnknownEnvironment(String),
    #[error("version {0:?} does not match the project's version pattern")]
    InvalidVersion(String),
}

/// Authorizes a signature-verified custom HMAC webhook trigger for
/// `(project, environment)` and `version`.
pub fn authorize_custom_webhook(
    config: &Config,
    project: &str,
    environment: &str,
    version: &str,
) -> Result<(Name, Name), CustomWebhookDenial> {
    let (project_name, project_config) = config
        .projects
        .get_key_value(project)
        .ok_or_else(|| CustomWebhookDenial::UnknownProject(project.to_owned()))?;
    let (env_name, _) = project_config
        .environments
        .get_key_value(environment)
        .ok_or_else(|| CustomWebhookDenial::UnknownEnvironment(environment.to_owned()))?;
    if !project_config.artifact.version_pattern.is_match(version) {
        return Err(CustomWebhookDenial::InvalidVersion(version.to_owned()));
    }
    Ok((project_name.clone(), env_name.clone()))
}
