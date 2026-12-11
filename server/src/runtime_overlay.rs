//! Overlays UI-managed configuration stored in SQLite (`managed_projects`,
//! `managed_targets`, and `integration:github`) on top of the base YAML
//! [`Config`], so changes made in the admin SPA take effect immediately
//! without editing `config.yaml` or restarting the server.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use deployer_config::{
    AdminRole, AllowRule, Artifact, Config, CosignIdentity, Environment, GitHubAppConfig,
    GitHubDeploymentRule, Name, Project, SecretRef, SecretValue, Target, VersionPattern,
};
use deployer_store::{ManagedProjectRecord, ManagedTargetRecord, Store};
use deployer_targets::{FetchSource, TransformStep};
use serde_json::Value;

const DEFAULT_VERSION_PATTERN: &str = r"^v\d+\.\d+\.\d+$";
const DEFAULT_COSIGN_ISSUER: &str = "https://token.actions.githubusercontent.com";
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

/// Result of applying the SQLite UI-managed overlay on top of a base YAML config.
pub(crate) struct EffectiveOverlay {
    pub config: Config,
    pub github_webhook_secrets: Vec<Vec<u8>>,
    pub gitlab_webhook_secrets: Vec<Vec<u8>>,
    pub gitlab_triggers: Vec<crate::gitlab::GitLabTriggerRule>,
    pub transforms: HashMap<String, Vec<TransformStep>>,
    pub ssh_identities: HashMap<(String, String), PathBuf>,
    pub fetches: HashMap<String, FetchSource>,
}

/// Builds the effective runtime [`Config`] and UI-configured GitHub/GitLab
/// webhook secrets from `base` + current SQLite state.
///
/// Invalid or incomplete UI drafts are logged and skipped rather than failing
/// startup or reload, preserving the base YAML configuration.
pub(crate) fn build_effective_config(base: &Config, store: &Store) -> EffectiveOverlay {
    let mut cfg = base.clone();

    // 1. GitHub & GitLab integration overlays (webhook secrets + metadata).
    let github_webhook_secrets = apply_github_overlay(&mut cfg, store);
    let gitlab_webhook_secrets = load_gitlab_webhook_secrets(store);

    // 2. Stored secrets (Keys → Secrets), resolved here so values reach the
    //    pipeline without going through the admin API.
    let secrets = store.managed_secret_values().unwrap_or_else(|e| {
        tracing::error!(error = %e, "cannot load managed secrets");
        HashMap::new()
    });

    // 3. Managed targets lookup map (including optional SSH private key paths).
    let (targets, target_ssh_keys) = load_managed_targets(store, &secrets);

    // 4. Managed projects overlay (4-stage JSON -> typed deployer_config::Project + transforms + fetches + SSH keys + GitLab triggers).
    let mut transforms = HashMap::new();
    let mut ssh_identities = HashMap::new();
    let mut fetches = HashMap::new();
    let mut gitlab_triggers = Vec::new();
    if let Ok(managed_projects) = store.list_managed_projects() {
        let default_aud = default_oidc_audience(&cfg);

        for rec in managed_projects {
            if let Ok(val) = serde_json::from_str::<Value>(&rec.config_json) {
                let steps = extract_transforms(&val);
                if !steps.is_empty() {
                    transforms.insert(rec.name.clone(), steps);
                }
                if let Some(fetch_src) = extract_fetch_source(&val, &secrets) {
                    fetches.insert(rec.name.clone(), fetch_src);
                }
                let deliveries = extract_deliveries(&val);
                for (env_raw, target_name) in &deliveries {
                    if let Some(key_path) = target_ssh_keys.get(target_name) {
                        ssh_identities
                            .insert((rec.name.clone(), env_raw.clone()), key_path.clone());
                    }
                }
                let default_env = val
                    .get("default_environment")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| deliveries.first().map(|(e, _)| e.as_str()))
                    .unwrap_or("production");
                gitlab_triggers.extend(extract_gitlab_triggers(&rec.name, default_env, &val));
            }
            if let Some((name, project)) =
                convert_managed_project(&rec, &cfg, &targets, &default_aud)
            {
                cfg.projects.insert(name, project);
            }
        }
    }

    EffectiveOverlay {
        config: cfg,
        github_webhook_secrets,
        gitlab_webhook_secrets,
        gitlab_triggers,
        transforms,
        ssh_identities,
        fetches,
    }
}

/// A reference to the stored secret `name`, with its value when it exists.
fn secret_ref(name: &str, secrets: &HashMap<String, String>) -> SecretRef {
    SecretRef {
        name: name.to_owned(),
        value: secrets.get(name).cloned().map(SecretValue::new),
    }
}

fn extract_fetch_source(val: &Value, secrets: &HashMap<String, String>) -> Option<FetchSource> {
    let primary = val
        .get("fetches")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .or_else(|| val.get("fetch"))?;
    let source = primary
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("oci");
    let expected_sha256 = primary
        .get("sha256")
        .or_else(|| primary.get("expected_sha256"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    match source {
        "https" => {
            let url_template = primary
                .get("url")
                .or_else(|| primary.get("image"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let auth_token = primary
                .get("auth_secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|name| secret_ref(name, secrets));
            Some(FetchSource::Https {
                url_template,
                expected_sha256,
                auth_token,
            })
        }
        "github_release" => {
            let repo = primary
                .get("repo")
                .or_else(|| primary.get("image"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let asset_template = primary
                .get("asset")
                .or_else(|| primary.get("asset_template"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("release-{{version}}.tar.gz")
                .to_owned();
            let base_url = primary
                .get("base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            // Seconds a missing asset (HTTP 404) is retried; capped, 0 or absent fails at once.
            let asset_wait_secs = primary
                .get("asset_wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(deployer_targets::fetch::MAX_ASSET_WAIT_SECS);
            Some(FetchSource::GitHubRelease {
                repo,
                asset_template,
                base_url,
                expected_sha256,
                asset_wait_secs,
            })
        }
        _ => None,
    }
}

fn extract_transforms(val: &Value) -> Vec<TransformStep> {
    let list = val
        .get("transforms")
        .and_then(Value::as_array)
        .or_else(|| val.get("transform").and_then(Value::as_array));
    let Some(arr) = list else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    for item in arr {
        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "subdir" => {
                if let Some(path) = item.get("path").and_then(Value::as_str)
                    && !path.trim().is_empty()
                {
                    steps.push(TransformStep::Subdir {
                        path: path.trim().to_owned(),
                    });
                }
            }
            "strip_prefix" => {
                if let Some(prefix) = item.get("prefix").and_then(Value::as_str)
                    && !prefix.trim().is_empty()
                {
                    steps.push(TransformStep::StripPrefix {
                        prefix: prefix.trim().to_owned(),
                    });
                }
            }
            "rename" => {
                if let (Some(from), Some(to)) = (
                    item.get("from").and_then(Value::as_str),
                    item.get("to").and_then(Value::as_str),
                ) && !from.trim().is_empty()
                    && !to.trim().is_empty()
                {
                    steps.push(TransformStep::Rename {
                        from: from.trim().to_owned(),
                        to: to.trim().to_owned(),
                    });
                }
            }
            "extract_tar" => {
                let strip = item
                    .get("strip_components")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(0);
                steps.push(TransformStep::ExtractTar {
                    strip_components: strip,
                });
            }
            "extract_zip" => {
                let strip = item
                    .get("strip_components")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(0);
                steps.push(TransformStep::ExtractZip {
                    strip_components: strip,
                });
            }
            "js" => {
                if let Some(script) = item.get("script").and_then(Value::as_str)
                    && !script.trim().is_empty()
                {
                    let timeout_ms = item.get("timeout_ms").and_then(Value::as_u64);
                    steps.push(TransformStep::Js {
                        script: script.to_owned(),
                        timeout_ms,
                    });
                }
            }
            _ => {}
        }
    }
    steps
}

fn apply_github_overlay(cfg: &mut Config, store: &Store) -> Vec<Vec<u8>> {
    let Some(raw) = store.get_admin_setting("github").ok().flatten() else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut secrets = Vec::new();
    let mut primary: Option<&Value> = None;
    for item in items {
        if let Some(secret) = item
            .get("webhook_secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            secrets.push(secret.as_bytes().to_vec());
            if primary.is_none() {
                primary = Some(item);
            }
        }
    }

    if let Some(first) = primary {
        match cfg.github.as_mut() {
            Some(gh) => {
                if gh.webhook_secret_env.is_none() {
                    gh.webhook_secret_env = Some("__UI_MANAGED__".to_owned());
                }
            }
            None => {
                let app_id = first.get("app_id").and_then(Value::as_u64).unwrap_or(0);
                let installation_id = first
                    .get("installation_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let api_base = first
                    .get("api_base")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_GITHUB_API_BASE)
                    .to_owned();
                cfg.github = Some(GitHubAppConfig {
                    app_id,
                    installation_id,
                    private_key_path: PathBuf::from("/unused-ui-github.pem"),
                    api_base,
                    webhook_secret_env: Some("__UI_MANAGED__".to_owned()),
                });
            }
        }
    }

    secrets
}

fn load_managed_targets(
    store: &Store,
    secrets: &HashMap<String, String>,
) -> (HashMap<String, Target>, HashMap<String, PathBuf>) {
    let mut map = HashMap::new();
    let mut ssh_keys = HashMap::new();
    let Ok(records) = store.list_managed_targets() else {
        return (map, ssh_keys);
    };
    for rec in records {
        if let Some(target) = convert_managed_target(&rec, secrets) {
            if rec.kind == "ssh"
                && let Some(ref key_name) = rec.ssh_key_name
                && let Ok(Some(key_rec)) = store.get_ssh_key(key_name)
            {
                let path = PathBuf::from(&key_rec.private_key_path);
                if path.is_absolute() {
                    ssh_keys.insert(rec.name.clone(), path);
                }
            }
            map.insert(rec.name, target);
        }
    }
    (map, ssh_keys)
}

fn convert_managed_target(
    rec: &ManagedTargetRecord,
    secrets: &HashMap<String, String>,
) -> Option<Target> {
    let mut val: Value = serde_json::from_str(&rec.config_json).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert("type".to_owned(), Value::String(rec.kind.clone()));
    // A stored signing secret is not part of the YAML schema: taken out here
    // and set on the parsed target below.
    let signing_secret = obj
        .remove("secret_ref")
        .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty());

    // Normalize string command into argv array if the UI saved a whitespace-split string.
    if matches!(rec.kind.as_str(), "ssh" | "script")
        && let Some(cmd_str) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned)
    {
        let argv: Vec<Value> = cmd_str
            .split_whitespace()
            .map(|w| Value::String(w.to_owned()))
            .collect();
        obj.insert("command".to_owned(), Value::Array(argv));
    }

    match serde_json::from_value::<Target>(val) {
        Ok(mut target) => {
            if let (
                Target::Webhook {
                    signing_secret: slot,
                    ..
                },
                Some(name),
            ) = (&mut target, signing_secret)
            {
                *slot = Some(secret_ref(&name, secrets));
            }
            Some(target)
        }
        Err(e) => {
            tracing::warn!(
                target = %rec.name,
                kind = %rec.kind,
                error = %e,
                "skipping UI-managed target that does not match runtime schema"
            );
            None
        }
    }
}

fn convert_managed_project(
    rec: &ManagedProjectRecord,
    cfg: &Config,
    targets: &HashMap<String, Target>,
    default_aud: &str,
) -> Option<(Name, Project)> {
    let project_name = match Name::try_from(rec.name.clone()) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(project = %rec.name, error = %e, "skipping UI-managed project with invalid name");
            return None;
        }
    };
    let val: Value = serde_json::from_str(&rec.config_json).ok()?;

    // 1. Primary Fetch -> Artifact.
    let fetch = val
        .get("fetches")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .or_else(|| val.get("fetch"))
        .unwrap_or(&val);

    let image = fetch
        .get("image")
        .or_else(|| val.get("image"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();

    let pat_str = fetch
        .get("version_pattern")
        .or_else(|| val.get("version_pattern"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_VERSION_PATTERN);
    let version_pattern = match VersionPattern::try_from(pat_str.to_owned()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(project = %rec.name, error = %e, "skipping UI-managed project with invalid version_pattern");
            return None;
        }
    };

    let cosign_val = fetch.get("cosign").or_else(|| val.get("cosign"));
    let cosign_identity = cosign_val
        .and_then(|c| c.get("identity"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let cosign_issuer = cosign_val
        .and_then(|c| c.get("issuer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_COSIGN_ISSUER)
        .to_owned();

    // 2. Triggers -> OIDC AllowRules + GitHubDeploymentRules + github_repo.
    let trigger_list = extract_triggers(&val);
    let mut allow_rules = Vec::new();
    let mut gh_rules = Vec::new();
    let mut github_repo: Option<String> = None;
    // No manual trigger, no manual dispatch.
    let mut manual_dispatch: Option<AdminRole> = None;

    for t in &trigger_list {
        let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "manual" => {
                let role = manual_trigger_min_role(t);
                // Several manual triggers: the most permissive one applies.
                manual_dispatch = Some(manual_dispatch.map_or(role, |r| r.min(role)));
            }
            "oidc" | "github_oidc" | "gitlab_oidc" => {
                let default_issuer = if kind == "gitlab_oidc" {
                    "gitlab"
                } else {
                    "github"
                };
                let issuer_raw = t
                    .get("issuer")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_issuer);
                // A pattern that would widen trust never becomes a rule, even
                // if it was stored before the API started rejecting it.
                let sub = t
                    .get("sub")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .filter(|s| {
                        let problem = deployer_config::sub_pattern_error(s);
                        if let Some(problem) = problem {
                            tracing::warn!(project = %rec.name, problem, "skipping OIDC trigger");
                        }
                        problem.is_none()
                    });
                if let (Ok(issuer_name), Some(sub_val)) =
                    (Name::try_from(issuer_raw.to_owned()), sub)
                    && cfg.issuers.contains_key(&issuer_name)
                {
                    let audience = t
                        .get("audience")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(default_aud)
                        .to_owned();
                    let mut claims = BTreeMap::new();
                    claims.insert("sub".to_owned(), sub_val.to_owned());
                    allow_rules.push(AllowRule {
                        issuer: issuer_name,
                        audience,
                        claims,
                    });
                }
            }
            "github_release" | "github_tag" | "github_branch" | "github_deployment" => {
                if let Some(repo) = t
                    .get("github_repo")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    github_repo = Some(repo.to_owned());
                }
                let creators: Vec<String> = t
                    .get("creators")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let raw_pattern = t
                    .get("ref_pattern")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        if kind == "github_branch" {
                            t.get("branch")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|b| format!("^{}$", escape_regex_literal(b)))
                        } else {
                            None
                        }
                    });
                // Fail closed: a pattern that does not compile drops the rule
                // instead of leaving it without a ref filter.
                let ref_pattern = match raw_pattern.map(VersionPattern::try_from).transpose() {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(project = %rec.name, error = %e, "skipping GitHub trigger with invalid ref_pattern");
                        continue;
                    }
                };
                gh_rules.push(GitHubDeploymentRule {
                    creators,
                    ref_pattern,
                });
            }
            _ => {}
        }
    }

    // 3. Deliveries -> Environments.
    let mut environments = BTreeMap::new();
    for (env_raw, target_name) in extract_deliveries(&val) {
        let Ok(env_name) = Name::try_from(env_raw.clone()) else {
            continue;
        };
        let Some(target) = targets.get(&target_name).cloned() else {
            tracing::warn!(
                project = %rec.name,
                environment = %env_raw,
                target = %target_name,
                "UI-managed deploy references unknown or invalid target"
            );
            continue;
        };
        environments.insert(
            env_name,
            Environment {
                allow: allow_rules.clone(),
                github_environment: None,
                allow_github_deployments: gh_rules.clone(),
                target,
            },
        );
    }

    if environments.is_empty() {
        return None;
    }

    Some((
        project_name,
        Project {
            artifact: Artifact {
                image,
                version_pattern,
                cosign: CosignIdentity {
                    identity: cosign_identity,
                    issuer: cosign_issuer,
                },
            },
            github_repo,
            environments,
            manual_dispatch,
        },
    ))
}

/// Minimum role of a manual trigger. A trigger saved before roles existed means
/// "admin and above", as manual dispatch always did; an unreadable value fails
/// closed to owners only.
fn manual_trigger_min_role(t: &Value) -> AdminRole {
    match t.get("min_role").and_then(Value::as_str).map(str::trim) {
        None | Some("") => AdminRole::Admin,
        Some(v) => AdminRole::parse(v).unwrap_or_else(|| {
            tracing::warn!(min_role = %v, "unknown manual trigger role; owners only");
            AdminRole::Owner
        }),
    }
}

fn extract_triggers(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.get("triggers").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(single) = val.get("trigger") {
        return vec![single.clone()];
    }
    if let Some(envs) = val.get("environments").and_then(Value::as_array) {
        return envs
            .iter()
            .filter_map(|e| e.get("trigger_sub").and_then(Value::as_str))
            .map(|sub| {
                serde_json::json!({
                    "kind": "oidc",
                    "issuer": "github",
                    "sub": sub,
                })
            })
            .collect();
    }
    Vec::new()
}

pub(crate) fn extract_deliveries(val: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("deliveries").and_then(Value::as_array) {
        for item in arr {
            if let (Some(env), Some(tgt)) = (
                item.get("environment").and_then(Value::as_str),
                item.get("target").and_then(Value::as_str),
            ) {
                out.push((env.trim().to_owned(), tgt.trim().to_owned()));
            }
        }
        return out;
    }
    if let Some(single) = val.get("delivery")
        && let (Some(env), Some(tgt)) = (
            single.get("environment").and_then(Value::as_str),
            single.get("target").and_then(Value::as_str),
        )
    {
        out.push((env.trim().to_owned(), tgt.trim().to_owned()));
        return out;
    }
    if let Some(envs) = val.get("environments").and_then(Value::as_array) {
        for item in envs {
            if let (Some(env), Some(tgt)) = (
                item.get("name").and_then(Value::as_str),
                item.get("target").and_then(Value::as_str),
            ) {
                out.push((env.trim().to_owned(), tgt.trim().to_owned()));
            }
        }
    }
    out
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn load_gitlab_webhook_secrets(store: &Store) -> Vec<Vec<u8>> {
    let Some(raw) = store.get_admin_setting("gitlab").ok().flatten() else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| {
            item.get("webhook_secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
        })
        .collect()
}

fn extract_gitlab_triggers(
    deploy_name: &str,
    default_env: &str,
    val: &Value,
) -> Vec<crate::gitlab::GitLabTriggerRule> {
    let mut out = Vec::new();
    for t in extract_triggers(val) {
        let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "gitlab_release" | "gitlab_tag" | "gitlab_branch") {
            continue;
        }
        let Some(project_path) = t
            .get("gitlab_project")
            .or_else(|| t.get("repo"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let raw_pattern = t
            .get("ref_pattern")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                if kind == "gitlab_branch" {
                    t.get("branch")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|b| format!("^{}$", escape_regex_literal(b)))
                } else {
                    None
                }
            });
        // Fail closed: an invalid pattern must not turn into "any ref".
        let ref_pattern = match raw_pattern.map(VersionPattern::try_from).transpose() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(deploy = %deploy_name, error = %e, "skipping GitLab trigger with invalid ref_pattern");
                continue;
            }
        };
        out.push(crate::gitlab::GitLabTriggerRule {
            deploy_name: deploy_name.to_owned(),
            environment: default_env.to_owned(),
            kind: kind.to_owned(),
            project_path: project_path.to_owned(),
            ref_pattern,
        });
    }
    out
}

/// The `aud` an OIDC trigger made in the UI expects when it sets none: the
/// server's public URL. The deploy builder shows it in the workflow snippet.
pub(crate) fn default_oidc_audience(cfg: &Config) -> String {
    cfg.admin
        .as_ref()
        .map(|a| a.public_url.clone())
        .unwrap_or_else(|| "https://deployer.local".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = r#"
server:
  listen: 127.0.0.1:0
  database: /unused.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  yaml-app:
    artifact:
      image: ghcr.io/acme/yaml-app
      version_pattern: '^v\d+$'
      cosign:
        identity: https://github.com/acme/yaml-app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          - issuer: github
            audience: aud
            claims:
              sub: repo:acme/yaml-app:environment:production
        target:
          type: script
          command: [/usr/local/bin/deploy, production]
"#;

    fn script_target() -> Target {
        serde_json::from_value(json!({
            "type": "script",
            "command": ["/usr/local/bin/deploy", "production"]
        }))
        .expect("script target")
    }

    fn project(config: Value) -> ManagedProjectRecord {
        ManagedProjectRecord {
            name: "web-api".to_owned(),
            config_json: config.to_string(),
            updated_at: 0,
            updated_by: "ops@example.com".to_owned(),
        }
    }

    fn github_rules(trigger: Value) -> Vec<GitHubDeploymentRule> {
        let cfg = Config::from_yaml(BASE).expect("config");
        let targets = HashMap::from([("runner".to_owned(), script_target())]);
        let rec = project(json!({
            "triggers": [trigger],
            "fetches": [{ "source": "oci", "image": "ghcr.io/acme/web-api" }],
            "deliveries": [{ "environment": "production", "target": "runner" }]
        }));
        let (_, project) =
            convert_managed_project(&rec, &cfg, &targets, "aud").expect("project converts");
        project
            .environments
            .values()
            .next()
            .expect("one environment")
            .allow_github_deployments
            .clone()
    }

    fn manual_dispatch(triggers: Value) -> Option<AdminRole> {
        let cfg = Config::from_yaml(BASE).expect("config");
        let targets = HashMap::from([("runner".to_owned(), script_target())]);
        let rec = project(json!({
            "triggers": triggers,
            "fetches": [{ "source": "oci", "image": "ghcr.io/acme/web-api" }],
            "deliveries": [{ "environment": "production", "target": "runner" }]
        }));
        let (_, project) =
            convert_managed_project(&rec, &cfg, &targets, "aud").expect("project converts");
        project.manual_dispatch
    }

    #[test]
    fn manual_trigger_sets_the_minimum_dispatch_role() {
        let manual =
            |role: &str| json!({ "kind": "manual", "provider": "manual", "min_role": role });
        // No manual trigger: no manual dispatch.
        assert_eq!(
            manual_dispatch(json!([{ "kind": "github_release", "github_repo": "acme/web-api" }])),
            None
        );
        assert_eq!(manual_dispatch(json!([])), None);
        assert_eq!(
            manual_dispatch(json!([manual("member")])),
            Some(AdminRole::Member)
        );
        assert_eq!(
            manual_dispatch(json!([manual("admin")])),
            Some(AdminRole::Admin)
        );
        assert_eq!(
            manual_dispatch(json!([manual("owner")])),
            Some(AdminRole::Owner)
        );
        // Saved before roles existed: admin and above, as before.
        assert_eq!(
            manual_dispatch(json!([{ "kind": "manual", "provider": "manual" }])),
            Some(AdminRole::Admin)
        );
        // Unreadable role fails closed to owners only.
        assert_eq!(
            manual_dispatch(json!([manual("root")])),
            Some(AdminRole::Owner)
        );
        // Several manual triggers: the most permissive applies.
        assert_eq!(
            manual_dispatch(json!([manual("owner"), manual("member")])),
            Some(AdminRole::Member)
        );
    }

    #[test]
    fn github_trigger_with_valid_ref_pattern_keeps_the_filter() {
        let rules = github_rules(json!({
            "kind": "github_release",
            "github_repo": "acme/web-api",
            "ref_pattern": "^v\\d+\\.\\d+\\.\\d+$"
        }));
        assert_eq!(rules.len(), 1);
        assert!(rules[0].ref_pattern.is_some());
    }

    #[test]
    fn github_trigger_with_invalid_ref_pattern_is_dropped_not_widened() {
        // Look-around is valid in JavaScript but not in Rust's regex crate.
        for bad in ["^v(?=1)\\d+$", "v\\d+", "^v(\\d+$"] {
            let rules = github_rules(json!({
                "kind": "github_release",
                "github_repo": "acme/web-api",
                "ref_pattern": bad
            }));
            assert!(rules.is_empty(), "{bad} must drop the rule, got {rules:?}");
        }
    }

    #[test]
    fn gitlab_trigger_with_invalid_ref_pattern_is_dropped_not_widened() {
        let cfg = json!({
            "triggers": [
                { "kind": "gitlab_tag", "gitlab_project": "acme/web", "ref_pattern": "^v(?=1)\\d+$" },
                { "kind": "gitlab_tag", "gitlab_project": "acme/web", "ref_pattern": "^v\\d+$" },
                { "kind": "gitlab_branch", "gitlab_project": "acme/web", "branch": "main" }
            ]
        });
        let rules = extract_gitlab_triggers("web-api", "production", &cfg);
        assert_eq!(rules.len(), 2, "only the two valid rules survive");
        assert!(rules.iter().all(|r| r.ref_pattern.is_some()));
        let tag = rules
            .iter()
            .find(|r| r.kind == "gitlab_tag")
            .expect("tag rule");
        let pat = tag.ref_pattern.as_ref().expect("pattern");
        assert!(pat.is_match("v1"));
        assert!(!pat.is_match("main"));
    }

    #[test]
    fn github_release_fetch_carries_a_capped_asset_wait() {
        let fetch = |extra: Value| {
            let mut f = json!({ "source": "github_release", "image": "acme/site" });
            f.as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            match extract_fetch_source(&json!({ "fetches": [f] }), &HashMap::new()) {
                Some(FetchSource::GitHubRelease {
                    asset_wait_secs, ..
                }) => asset_wait_secs,
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(fetch(json!({})), 0);
        assert_eq!(fetch(json!({ "asset_wait_secs": 600 })), 600);
        assert_eq!(
            fetch(json!({ "asset_wait_secs": 999_999 })),
            deployer_targets::fetch::MAX_ASSET_WAIT_SECS
        );
        assert_eq!(fetch(json!({ "asset_wait_secs": "10" })), 0);
    }

    #[test]
    fn stored_secrets_resolve_for_https_fetch_and_webhook_targets() {
        let secrets = HashMap::from([("artifact-token".to_owned(), "tok-123".to_owned())]);
        let token = |name: &str| {
            let val = json!({ "fetches": [{ "source": "https", "url": "https://dl.example.com/a.tgz", "auth_secret": name }] });
            match extract_fetch_source(&val, &secrets) {
                Some(FetchSource::Https { auth_token, .. }) => auth_token,
                other => panic!("unexpected {other:?}"),
            }
        };
        let found = token("artifact-token").expect("reference");
        assert_eq!(found.resolve(), Ok("tok-123"));
        // A reference to a secret that is gone stays, so the deploy fails
        // instead of downloading without credentials.
        let gone = token("deleted").expect("reference");
        assert!(
            gone.resolve()
                .expect_err("secret is gone")
                .contains("does not exist")
        );
        assert!(token("").is_none());

        let hook = |config: Value| {
            convert_managed_target(
                &ManagedTargetRecord {
                    name: "hook".into(),
                    kind: "webhook".into(),
                    config_json: config.to_string(),
                    ssh_key_name: None,
                    updated_at: 0,
                    updated_by: "t".into(),
                },
                &HashMap::from([("hook-key".to_owned(), "k".to_owned())]),
            )
        };
        match hook(json!({ "url": "https://hooks.example.com/d", "secret_ref": "hook-key" })) {
            Some(Target::Webhook {
                signing_secret: Some(s),
                secret_env: None,
                ..
            }) => {
                assert_eq!(s.resolve(), Ok("k"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match hook(json!({ "url": "https://hooks.example.com/d" })) {
            Some(Target::Webhook {
                signing_secret: None,
                ..
            }) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}
