//! Cross-field validation. Runs after parsing and collects every error.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::ValidationError;
use crate::schema::{
    AdminConfig, AllowRule, Artifact, Config, GitHubAppConfig, Issuer, Notification,
    RegistryAuthConfig, Target,
};

/// Claims checked by dedicated fields or by token validation itself; listing them
/// under `claims` would be ambiguous.
const RESERVED_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

/// Minimum and maximum allowed admin session lifetimes (1 minute to 30 days).
const MIN_ADMIN_SESSION_TTL_SECS: u64 = 60;
const MAX_ADMIN_SESSION_TTL_SECS: u64 = 30 * 24 * 3600;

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

/// Telegram chat: numeric ID (groups/channels are negative) or a public `@username`.
static TELEGRAM_CHAT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})\z").expect("static regex is valid")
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

const MAX_NO_CACHE_GLOBS: usize = 32;

/// A `Cache-Control` value: printable ASCII, so it cannot split the header.
fn is_valid_cache_control(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value.trim() == value
        && value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// A relative file glob: no leading `/`, no `.`/`..` segments, no empty segments.
fn is_valid_file_glob(glob: &str) -> bool {
    (1..=256).contains(&glob.len())
        && glob.bytes().all(|b| b.is_ascii_graphic())
        && !glob.contains('\\')
        && glob
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z")
        .expect("static regex is valid")
});

static ENV_VAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\z").expect("static regex is valid")
});

static GITHUB_REPO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}\z")
        .expect("static regex is valid")
});

static GITHUB_LOGIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?\z")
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

        if let Some(admin) = &self.admin {
            check_admin(&mut errors, "admin", admin);
        }

        if let Some(github) = &self.github {
            check_github(&mut errors, "github", github);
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
        let mut seen_gh_targets: HashSet<(String, String)> = HashSet::new();
        for (project_name, project) in &self.projects {
            let project_path = format!("projects.{project_name}");
            check_artifact(
                &mut errors,
                &format!("{project_path}.artifact"),
                &project.artifact,
            );
            if let Some(repo) = &project.github_repo
                && !is_valid_github_repo(repo)
            {
                errors.push(
                    format!("{project_path}.github_repo"),
                    "must be a valid GitHub repository in owner/repo format",
                );
            }

            if project.environments.is_empty() {
                errors.push(
                    format!("{project_path}.environments"),
                    "at least one environment is required",
                );
            }
            for (env_name, env) in &project.environments {
                let env_path = format!("{project_path}.environments.{env_name}");
                if let Some(gh_env) = &env.github_environment
                    && (!is_clean(gh_env) || gh_env.len() > 255)
                {
                    errors.push(
                        format!("{env_path}.github_environment"),
                        "must be 1..255 printable characters",
                    );
                }
                if !env.allow_github_deployments.is_empty() {
                    if let Some(repo) = &project.github_repo {
                        let effective_env = env
                            .github_environment
                            .as_deref()
                            .unwrap_or(env_name.as_str());
                        if !seen_gh_targets
                            .insert((repo.to_ascii_lowercase(), effective_env.to_owned()))
                        {
                            errors.push(
                                format!("{env_path}.allow_github_deployments"),
                                "duplicate GitHub (repo, environment) webhook target",
                            );
                        }
                    } else {
                        errors.push(
                            format!("{env_path}.allow_github_deployments"),
                            "requires project github_repo to be configured",
                        );
                    }
                    for (i, rule) in env.allow_github_deployments.iter().enumerate() {
                        for (j, creator) in rule.creators.iter().enumerate() {
                            if !GITHUB_LOGIN_RE.is_match(creator) {
                                errors.push(
                                    format!(
                                        "{env_path}.allow_github_deployments[{i}].creators[{j}]"
                                    ),
                                    "must be a valid GitHub username (or <app>[bot])",
                                );
                            }
                        }
                    }
                }
                if env.allow.is_empty() {
                    errors.push(format!("{env_path}.allow"), "at least one rule is required");
                }
                for (i, rule) in env.allow.iter().enumerate() {
                    check_allow_rule(&mut errors, &format!("{env_path}.allow[{i}]"), rule, self);
                }
                check_target(&mut errors, &format!("{env_path}.target"), &env.target);
            }
        }

        for (i, notification) in self.notifications.iter().enumerate() {
            check_notification(
                &mut errors,
                &format!("notifications[{i}]"),
                notification,
                self,
            );
        }

        for (host, auth) in &self.registries {
            check_registry(&mut errors, &format!("registries.{host}"), host, auth);
        }

        errors.0
    }
}

fn is_valid_registry_host(value: &str) -> bool {
    let (host, port) = match value.split_once(':') {
        Some((h, p)) => {
            let Ok(port) = p.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
            (h, Some(port))
        }
        None => (value, None),
    };
    let _ = port;
    !host.is_empty() && host == host.to_ascii_lowercase() && HOST_RE.is_match(host)
}

fn check_registry(errors: &mut Errors, path: &str, host: &str, auth: &RegistryAuthConfig) {
    if !is_valid_registry_host(host) {
        errors.push(path, "registry key must be a lowercase host or host:port");
    }
    match (&auth.username, &auth.username_env) {
        (Some(user), None) => {
            if !is_clean(user) || user.contains(':') {
                errors.push(
                    format!("{path}.username"),
                    "must be non-empty, printable, and contain no ':'",
                );
            }
        }
        (None, Some(env_var)) => {
            if !ENV_VAR_RE.is_match(env_var) {
                errors.push(
                    format!("{path}.username_env"),
                    "must be a valid environment variable name",
                );
            }
        }
        (Some(_), Some(_)) => {
            errors.push(path, "username and username_env are mutually exclusive");
        }
        (None, None) => {
            errors.push(path, "either username or username_env is required");
        }
    }
    if !ENV_VAR_RE.is_match(&auth.password_env) {
        errors.push(
            format!("{path}.password_env"),
            "must be a valid environment variable name",
        );
    }
}

fn is_valid_notification_url(value: &str) -> bool {
    if is_https_url(value) {
        return true;
    }
    if let Some(rest) = value.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        return (host == "localhost" || host == "127.0.0.1")
            && !value.chars().any(|c| c.is_whitespace() || c.is_control());
    }
    false
}

fn check_notification_url(errors: &mut Errors, path: &str, url: &str) {
    if !is_valid_notification_url(url) {
        errors.push(
            format!("{path}.url"),
            "must be an https:// URL (or http://localhost / http://127.0.0.1 for local testing)",
        );
    }
}

fn check_notification(
    errors: &mut Errors,
    path: &str,
    notification: &Notification,
    config: &Config,
) {
    match notification {
        Notification::Webhook {
            url, secret_env, ..
        } => {
            check_notification_url(errors, path, url);
            if let Some(env_var) = secret_env
                && !ENV_VAR_RE.is_match(env_var)
            {
                errors.push(
                    format!("{path}.secret_env"),
                    "must be a valid environment variable name",
                );
            }
        }
        Notification::Slack { url, .. }
        | Notification::Teams { url, .. }
        | Notification::Discord { url, .. }
        | Notification::GoogleChat { url, .. } => check_notification_url(errors, path, url),
        Notification::Telegram {
            bot_token_env,
            chat_id,
            api_base,
            ..
        } => {
            if !ENV_VAR_RE.is_match(bot_token_env) {
                errors.push(
                    format!("{path}.bot_token_env"),
                    "must be a valid environment variable name",
                );
            }
            if !TELEGRAM_CHAT_RE.is_match(chat_id) {
                errors.push(
                    format!("{path}.chat_id"),
                    "must be a numeric chat ID or a public @channel username",
                );
            }
            if !is_valid_notification_url(api_base) || api_base.ends_with('/') {
                errors.push(
                    format!("{path}.api_base"),
                    "must be an https:// base URL without a trailing slash",
                );
            }
        }
    }

    let events = notification.events();
    let projects = notification.projects();
    if events.is_empty() {
        errors.push(format!("{path}.events"), "at least one event is required");
    }
    let mut seen_events = HashSet::new();
    for (i, ev) in events.iter().enumerate() {
        if !seen_events.insert(*ev) {
            errors.push(
                format!("{path}.events[{i}]"),
                "duplicate notification event",
            );
        }
    }
    for (i, project) in projects.iter().enumerate() {
        if !config.projects.contains_key(project) {
            errors.push(
                format!("{path}.projects[{i}]"),
                format!("unknown project {:?}", project.as_str()),
            );
        }
    }
}

fn is_valid_github_repo(value: &str) -> bool {
    if !GITHUB_REPO_RE.is_match(value) {
        return false;
    }
    !matches!(value.split_once('/'), Some((_, "." | "..")))
}

fn check_github(errors: &mut Errors, path: &str, github: &GitHubAppConfig) {
    if github.app_id == 0 {
        errors.push(format!("{path}.app_id"), "must be greater than 0");
    }
    if github.installation_id == 0 {
        errors.push(format!("{path}.installation_id"), "must be greater than 0");
    }
    if !github.private_key_path.is_absolute() {
        errors.push(
            format!("{path}.private_key_path"),
            "must be an absolute path",
        );
    }
    let valid_base = !github.api_base.ends_with('/')
        && !github.api_base.contains('?')
        && !github.api_base.contains('#')
        && (is_https_url(&github.api_base) || is_valid_admin_origin(&github.api_base));
    if !valid_base {
        errors.push(
            format!("{path}.api_base"),
            "must be an https:// URL without trailing slash (or http://localhost[:port] / http://127.0.0.1[:port] for local testing)",
        );
    }
    if let Some(secret_env) = &github.webhook_secret_env
        && !ENV_VAR_RE.is_match(secret_env)
    {
        errors.push(
            format!("{path}.webhook_secret_env"),
            "must be a valid environment variable name",
        );
    }
}

fn is_valid_admin_origin(value: &str) -> bool {
    let (is_http, rest) = if let Some(rest) = value.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (true, rest)
    } else {
        return false;
    };

    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return false;
    }

    let (host, port) = match rest.split_once(':') {
        Some((host, port_str)) => {
            let Ok(port) = port_str.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
            (host, Some(port))
        }
        None => (rest, None),
    };

    let _ = port;
    if !HOST_RE.is_match(host) {
        return false;
    }
    if is_http && host != "localhost" && host != "127.0.0.1" {
        return false;
    }
    true
}

/// Returns `true` if `value` is a valid email address.
pub fn is_valid_email(value: &str) -> bool {
    value.len() <= 254 && EMAIL_RE.is_match(value)
}

/// Returns `true` if `value` is a valid hostname or IPv4 address.
/// Checks a `sub` claim value that may hold `*` wildcards (see
/// `deployer_policy`: `*` stands for any run of characters other than `:`).
/// The first three `:`-separated segments must be literal, so a pattern can
/// never widen who is trusted: `repo:owner/name:environment` or
/// `project_path:group/project:ref_type`, never `repo:*` or `repo:owner/name:*`
/// (which would also match `pull_request`). Returns the problem, if any.
pub fn sub_pattern_error(sub: &str) -> Option<&'static str> {
    if !sub.contains('*') {
        return None;
    }
    let segments: Vec<&str> = sub.split(':').collect();
    if segments.len() < 4
        || segments[..3]
            .iter()
            .any(|seg| seg.is_empty() || seg.contains('*'))
    {
        return Some(
            "wildcards are allowed only after the first three ':' segments \
             (e.g. repo:owner/app:ref:refs/tags/v*)",
        );
    }
    None
}

pub fn is_valid_host(value: &str) -> bool {
    HOST_RE.is_match(value)
}

fn check_admin(errors: &mut Errors, path: &str, admin: &AdminConfig) {
    if !is_valid_admin_origin(&admin.public_url) {
        errors.push(
            format!("{path}.public_url"),
            "must be an https:// origin without path (or http://localhost[:port] / http://127.0.0.1[:port] for local development)",
        );
    }
    let mut seen = HashSet::new();
    for (i, email) in admin.emails.iter().enumerate() {
        if !is_valid_email(email) {
            errors.push(
                format!("{path}.emails[{i}]"),
                "must be a valid email address",
            );
        } else {
            let normalized = email.to_ascii_lowercase();
            if !seen.insert(normalized) {
                errors.push(
                    format!("{path}.emails[{i}]"),
                    "duplicate admin email address",
                );
            }
        }
    }
    if !(MIN_ADMIN_SESSION_TTL_SECS..=MAX_ADMIN_SESSION_TTL_SECS).contains(&admin.session_ttl_secs)
    {
        errors.push(
            format!("{path}.session_ttl_secs"),
            "must be between 60 and 2592000 seconds",
        );
    }

    if let Some(smtp) = &admin.smtp {
        let smtp_path = format!("{path}.smtp");
        if !HOST_RE.is_match(&smtp.host) {
            errors.push(
                format!("{smtp_path}.host"),
                "must be a hostname or IPv4 address",
            );
        }
        if smtp.port == 0 {
            errors.push(format!("{smtp_path}.port"), "must not be 0");
        }
        if !is_valid_email(&smtp.from) {
            errors.push(format!("{smtp_path}.from"), "must be a valid email address");
        }
        if let Some(username) = &smtp.username
            && !is_clean(username)
        {
            errors.push(format!("{smtp_path}.username"), "must not be empty");
        }
        if let Some(password_env) = &smtp.password_env
            && !ENV_VAR_RE.is_match(password_env)
        {
            errors.push(
                format!("{smtp_path}.password_env"),
                "must be a valid environment variable name",
            );
        }
        if smtp.username.is_some() != smtp.password_env.is_some() {
            errors.push(
                smtp_path,
                "username and password_env must either both be set or both be omitted",
            );
        }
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
        if claim == "sub"
            && let Some(problem) = sub_pattern_error(value)
        {
            errors.push(format!("{path}.claims.sub"), problem);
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
            cache_control,
            no_cache,
            acl: _,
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
            if let Some(value) = cache_control
                && !is_valid_cache_control(value)
            {
                errors.push(
                    format!("{path}.cache_control"),
                    "must be 1-256 printable ASCII characters, e.g. public, max-age=31536000, immutable",
                );
            }
            if no_cache.len() > MAX_NO_CACHE_GLOBS {
                errors.push(
                    format!("{path}.no_cache"),
                    format!("must list at most {MAX_NO_CACHE_GLOBS} patterns"),
                );
            }
            for (i, glob) in no_cache.iter().enumerate() {
                if !is_valid_file_glob(glob) {
                    errors.push(
                        format!("{path}.no_cache[{i}]"),
                        "must be a relative file pattern like *.html or docs/**/*.json",
                    );
                }
            }
        }
        Target::Script { command } => {
            check_command(errors, &format!("{path}.command"), command, true);
        }
        Target::Webhook {
            url,
            secret_env,
            timeout_secs,
            ..
        } => {
            if !is_valid_notification_url(url) {
                errors.push(
                    format!("{path}.url"),
                    "must be an https:// URL (http:// is allowed only for localhost/127.0.0.1)",
                );
            }
            if let Some(var) = secret_env
                && !ENV_VAR_RE.is_match(var)
            {
                errors.push(
                    format!("{path}.secret_env"),
                    "must be a valid environment variable name",
                );
            }
            if let Some(secs) = timeout_secs
                && (*secs == 0 || *secs > 3600)
            {
                errors.push(
                    format!("{path}.timeout_secs"),
                    "must be between 1 and 3600 seconds",
                );
            }
        }
        Target::Kubernetes {
            namespace,
            workload,
            container,
            kubeconfig,
            context,
            timeout_secs,
        } => {
            if !is_k8s_label(namespace, 63) {
                errors.push(
                    format!("{path}.namespace"),
                    "must be a valid Kubernetes DNS label (lowercase alphanumeric and '-')",
                );
            }
            if !is_k8s_workload(workload) {
                errors.push(
                    format!("{path}.workload"),
                    "must be deployment/<name>, statefulset/<name>, or daemonset/<name>",
                );
            }
            if !is_k8s_label(container, 63) {
                errors.push(
                    format!("{path}.container"),
                    "must be a valid Kubernetes container name (lowercase alphanumeric and '-')",
                );
            }
            check_kube_common(
                errors,
                path,
                kubeconfig.as_deref(),
                context.as_deref(),
                *timeout_secs,
            );
        }
        Target::Helm {
            release,
            namespace,
            chart,
            values_files,
            set_image,
            set_digest,
            set_version,
            kubeconfig,
            context,
            timeout_secs,
        } => {
            if !is_k8s_label(release, 53) {
                errors.push(
                    format!("{path}.release"),
                    "must be a valid Helm release name (1..53 lowercase alphanumeric and '-')",
                );
            }
            if !is_k8s_label(namespace, 63) {
                errors.push(
                    format!("{path}.namespace"),
                    "must be a valid Kubernetes DNS label (lowercase alphanumeric and '-')",
                );
            }
            if !is_valid_helm_chart(chart) {
                errors.push(
                    format!("{path}.chart"),
                    "must be an absolute path or an oci:// chart reference",
                );
            }
            for (i, vf) in values_files.iter().enumerate() {
                if !vf.is_absolute() {
                    errors.push(
                        format!("{path}.values_files[{i}]"),
                        "must be an absolute path",
                    );
                }
            }
            if set_image.is_none() && set_digest.is_none() {
                errors.push(
                    path,
                    "at least one of set_image or set_digest is required to pin the deploy by digest",
                );
            }
            for (field, key) in [
                ("set_image", set_image),
                ("set_digest", set_digest),
                ("set_version", set_version),
            ] {
                if let Some(k) = key
                    && !is_valid_helm_key(k)
                {
                    errors.push(
                        format!("{path}.{field}"),
                        "must contain only letters, digits, '.', '_' or '-' and not start with '-'",
                    );
                }
            }
            check_kube_common(
                errors,
                path,
                kubeconfig.as_deref(),
                context.as_deref(),
                *timeout_secs,
            );
        }
    }
}

fn check_kube_common(
    errors: &mut Errors,
    path: &str,
    kubeconfig: Option<&std::path::Path>,
    context: Option<&str>,
    timeout_secs: Option<u64>,
) {
    if let Some(kc) = kubeconfig
        && !kc.is_absolute()
    {
        errors.push(format!("{path}.kubeconfig"), "must be an absolute path");
    }
    if let Some(ctx) = context
        && (!is_clean(ctx) || ctx.starts_with('-') || ctx.chars().any(char::is_whitespace))
    {
        errors.push(
            format!("{path}.context"),
            "must be non-empty, contain no whitespace, and not start with '-'",
        );
    }
    if let Some(secs) = timeout_secs
        && (secs == 0 || secs > 3600)
    {
        errors.push(
            format!("{path}.timeout_secs"),
            "must be between 1 and 3600 seconds",
        );
    }
}

fn is_k8s_label(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    let bytes = value.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    is_alnum(bytes[0])
        && is_alnum(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

fn is_k8s_workload(value: &str) -> bool {
    let Some((kind, name)) = value.split_once('/') else {
        return false;
    };
    matches!(kind, "deployment" | "statefulset" | "daemonset") && is_k8s_label(name, 253)
}

fn is_valid_helm_chart(value: &str) -> bool {
    if !is_clean(value) || value.chars().any(char::is_whitespace) || value.starts_with('-') {
        return false;
    }
    if let Some(rest) = value.strip_prefix("oci://") {
        !rest.is_empty() && !rest.contains("..")
    } else {
        std::path::Path::new(value).is_absolute()
    }
}

fn is_valid_helm_key(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
