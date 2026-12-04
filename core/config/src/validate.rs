//! Cross-field validation. Runs after parsing and collects every error.

use std::sync::LazyLock;

use regex::Regex;

use crate::ValidationError;
use crate::schema::{AllowRule, Artifact, Config, Issuer, Target};

/// Claims checked by dedicated fields or by token validation itself; listing them
/// under `claims` would be ambiguous.
const RESERVED_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

static IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    // registry host[:port] / one or more lowercase path components; no tag or digest.
    Regex::new(
        r"\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+\z",
    )
    .expect("static regex is valid")
});

static HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    // DNS name or IPv4 address; must not start with '-' so it can never be an ssh option.
    Regex::new(r"\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z")
        .expect("static regex is valid")
});

static SSH_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z_][a-z0-9_-]{0,31}\z").expect("static regex is valid"));

static BUCKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\z").expect("static regex is valid")
});

static REGION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[a-z]{2}(?:-[a-z]+)+-[0-9]+\z").expect("static regex is valid")
});

static CLOUDFRONT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Z0-9]{1,32}\z").expect("static regex is valid"));

static S3_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z0-9!_.*'()-]+(?:/[A-Za-z0-9!_.*'()-]+)*/?\z")
        .expect("static regex is valid")
});

struct Errors(Vec<ValidationError>);

impl Errors {
    fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(ValidationError {
            path: path.into(),
            message: message.into(),
        });
    }
}

impl Config {
    /// Checks rules that parsing alone cannot express. Returns every error found;
    /// an empty list means the configuration is valid.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errors = Errors(Vec::new());

        if !self.server.cosign_binary.is_absolute() {
            errors.push("server.cosign_binary", "must be an absolute path");
        }

        if self.issuers.is_empty() {
            errors.push("issuers", "at least one issuer is required");
        }
        for (name, issuer) in &self.issuers {
            check_issuer(&mut errors, &format!("issuers.{name}"), issuer);
        }

        if self.projects.is_empty() {
            errors.push("projects", "at least one project is required");
        }
        for (project_name, project) in &self.projects {
            let project_path = format!("projects.{project_name}");
            check_artifact(
                &mut errors,
                &format!("{project_path}.artifact"),
                &project.artifact,
            );

            if project.environments.is_empty() {
                errors.push(
                    format!("{project_path}.environments"),
                    "at least one environment is required",
                );
            }
            for (env_name, env) in &project.environments {
                let env_path = format!("{project_path}.environments.{env_name}");
                if env.allow.is_empty() {
                    errors.push(format!("{env_path}.allow"), "at least one rule is required");
                }
                for (i, rule) in env.allow.iter().enumerate() {
                    check_allow_rule(&mut errors, &format!("{env_path}.allow[{i}]"), rule, self);
                }
                check_target(&mut errors, &format!("{env_path}.target"), &env.target);
            }
        }

        errors.0
    }
}

fn is_https_url(value: &str) -> bool {
    value.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty() && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
    })
}

fn is_clean(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn check_issuer(errors: &mut Errors, path: &str, issuer: &Issuer) {
    if !is_https_url(&issuer.url) {
        errors.push(format!("{path}.url"), "must be an https:// URL");
    }
    if issuer.max_token_age_secs == 0 || issuer.max_token_age_secs > 3600 {
        errors.push(
            format!("{path}.max_token_age_secs"),
            "must be between 1 and 3600 seconds",
        );
    }
}

fn check_artifact(errors: &mut Errors, path: &str, artifact: &Artifact) {
    if !IMAGE_RE.is_match(&artifact.image) {
        errors.push(
            format!("{path}.image"),
            "must be an OCI repository like registry/owner/name, without tag or digest",
        );
    }
    if !is_clean(&artifact.cosign.identity) {
        errors.push(format!("{path}.cosign.identity"), "must not be empty");
    }
    if !is_https_url(&artifact.cosign.issuer) {
        errors.push(format!("{path}.cosign.issuer"), "must be an https:// URL");
    }
}

fn check_allow_rule(errors: &mut Errors, path: &str, rule: &AllowRule, config: &Config) {
    if !config.issuers.contains_key(&rule.issuer) {
        errors.push(
            format!("{path}.issuer"),
            format!("unknown issuer {:?}", rule.issuer.as_str()),
        );
    }
    if !is_clean(&rule.audience) {
        errors.push(format!("{path}.audience"), "must not be empty");
    }
    if !rule.claims.contains_key("sub") {
        errors.push(format!("{path}.claims"), "must include \"sub\"");
    }
    for (claim, value) in &rule.claims {
        if RESERVED_CLAIMS.contains(&claim.as_str()) {
            errors.push(
                format!("{path}.claims.{claim}"),
                "is checked by the issuer/audience fields or token validation; remove it",
            );
        }
        if !is_clean(claim) || !is_clean(value) {
            errors.push(
                format!("{path}.claims.{claim}"),
                "name and value must not be empty",
            );
        }
    }
}

fn check_command(errors: &mut Errors, path: &str, command: &[String], require_absolute: bool) {
    match command.first() {
        None => errors.push(path, "must not be empty"),
        Some(program) if require_absolute && !program.starts_with('/') => {
            errors.push(format!("{path}[0]"), "must be an absolute path");
        }
        Some(_) => {}
    }
    for (i, arg) in command.iter().enumerate() {
        if arg.is_empty() || arg.chars().any(char::is_control) {
            errors.push(
                format!("{path}[{i}]"),
                "must be non-empty and contain no control characters",
            );
        }
    }
}

fn check_target(errors: &mut Errors, path: &str, target: &Target) {
    match target {
        Target::Ssh {
            host,
            user,
            port,
            command,
        } => {
            if !HOST_RE.is_match(host) {
                errors.push(format!("{path}.host"), "must be a hostname or IPv4 address");
            }
            if !SSH_USER_RE.is_match(user) {
                errors.push(format!("{path}.user"), "must be a valid POSIX user name");
            }
            if *port == Some(0) {
                errors.push(format!("{path}.port"), "must not be 0");
            }
            check_command(errors, &format!("{path}.command"), command, false);
        }
        Target::Compose { project_dir } => {
            if !project_dir.is_absolute() {
                errors.push(format!("{path}.project_dir"), "must be an absolute path");
            }
        }
        Target::S3 {
            bucket,
            prefix,
            region,
            cloudfront_distribution_id,
        } => {
            if !BUCKET_RE.is_match(bucket) {
                errors.push(format!("{path}.bucket"), "must be a valid S3 bucket name");
            }
            if let Some(prefix) = prefix
                && (!S3_PREFIX_RE.is_match(prefix)
                    || prefix.split('/').any(|s| s == ".." || s == "."))
            {
                errors.push(
                    format!("{path}.prefix"),
                    "must be a relative key prefix without '.' or '..' segments",
                );
            }
            if let Some(region) = region
                && !REGION_RE.is_match(region)
            {
                errors.push(
                    format!("{path}.region"),
                    "must be an AWS region like eu-west-1",
                );
            }
            if let Some(id) = cloudfront_distribution_id
                && !CLOUDFRONT_ID_RE.is_match(id)
            {
                errors.push(
                    format!("{path}.cloudfront_distribution_id"),
                    "must be an uppercase alphanumeric distribution ID",
                );
            }
        }
        Target::Script { command } => {
            check_command(errors, &format!("{path}.command"), command, true);
        }
    }
}
