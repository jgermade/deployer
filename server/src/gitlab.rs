//! GitLab integration: API helpers (project/branch discovery, 1-click webhook
//! registration) and inbound `POST /v1/webhooks/gitlab` handler.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deployer_config::VersionPattern;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{App, Backends};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const USER_AGENT: &str = concat!("deployer/", env!("CARGO_PKG_VERSION"));

/// Project metadata returned by GitLab's `GET /api/v4/projects`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLabProjectInfo {
    pub id: u64,
    pub path_with_namespace: String,
    pub default_branch: String,
    pub visibility: String,
    pub base_url: String,
}

/// Runtime trigger rule compiled from UI-managed GitLab triggers.
#[derive(Debug, Clone)]
pub struct GitLabTriggerRule {
    pub deploy_name: String,
    pub environment: String,
    pub kind: String, // "gitlab_release" | "gitlab_tag" | "gitlab_branch"
    pub project_path: String,
    pub ref_pattern: Option<VersionPattern>,
}

/// Validates a GitLab project path (`group/repo` or `group/subgroup/repo`).
pub fn is_valid_gitlab_project_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 256 {
        return false;
    }
    let mut parts = path.split('/');
    let mut count = 0usize;
    for seg in &mut parts {
        if seg.is_empty()
            || seg.len() > 100
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Percent-encodes `/` as `%2F` for GitLab REST API v4 project paths.
fn encode_project_path(path: &str) -> String {
    path.replace('/', "%2F")
}

fn gitlab_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("cannot build GitLab HTTP client: {e}"))
}

/// Authentication mode for GitLab REST API v4 calls.
#[derive(Debug, Clone, Copy)]
pub enum GitLabAuth<'a> {
    Pat(&'a str),
    OAuth(&'a str),
}

fn apply_auth(req: reqwest::RequestBuilder, auth: GitLabAuth<'_>) -> reqwest::RequestBuilder {
    match auth {
        GitLabAuth::Pat(tok) => req.header("PRIVATE-TOKEN", tok),
        GitLabAuth::OAuth(tok) => req.bearer_auth(tok),
    }
}

/// Token payload returned by GitLab's `POST /oauth/token`.
#[derive(Debug, Clone, Deserialize)]
pub struct GitLabOAuthTokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// Exchanges a GitLab OAuth 2.0 authorization `code` for access/refresh tokens.
pub async fn exchange_oauth_code(
    base_url: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
) -> Result<GitLabOAuthTokens, String> {
    let client = gitlab_http_client()?;
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/oauth/token");
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("code", code)
        .append_pair("grant_type", "authorization_code")
        .append_pair("redirect_uri", redirect_uri)
        .finish();
    let res = client
        .post(&url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .map_err(|e| format!("GitLab OAuth token exchange failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitLab OAuth token exchange returned HTTP {}",
            res.status()
        ));
    }
    res.json::<GitLabOAuthTokens>()
        .await
        .map_err(|e| format!("invalid GitLab OAuth token JSON: {e}"))
}

/// Fetches the authenticated GitLab user's username via `GET /api/v4/user`.
pub async fn fetch_gitlab_username(base_url: &str, auth: GitLabAuth<'_>) -> Option<String> {
    let client = gitlab_http_client().ok()?;
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/api/v4/user");
    let res = apply_auth(client.get(&url), auth).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    let val: serde_json::Value = res.json().await.ok()?;
    val.get("username")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Lists GitLab projects accessible to the provided OAuth or Access Token.
pub async fn list_gitlab_projects(
    base_url: &str,
    auth: GitLabAuth<'_>,
) -> Result<Vec<GitLabProjectInfo>, String> {
    let client = gitlab_http_client()?;
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/api/v4/projects?membership=true&simple=true&per_page=100");
    let res = apply_auth(client.get(&url), auth)
        .send()
        .await
        .map_err(|e| format!("GitLab projects request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitLab projects request returned HTTP {}",
            res.status()
        ));
    }
    let arr: Vec<serde_json::Value> = res
        .json()
        .await
        .map_err(|e| format!("invalid GitLab projects JSON: {e}"))?;
    let mut out = Vec::new();
    for item in arr {
        let Some(path) = item
            .get("path_with_namespace")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let id = item
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let default_branch = item
            .get("default_branch")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("main")
            .to_owned();
        let visibility = item
            .get("visibility")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("private")
            .to_owned();
        out.push(GitLabProjectInfo {
            id,
            path_with_namespace: path.to_owned(),
            default_branch,
            visibility,
            base_url: base.to_owned(),
        });
    }
    out.sort_by(|a, b| a.path_with_namespace.cmp(&b.path_with_namespace));
    Ok(out)
}

/// Lists repository branches for a GitLab project.
pub async fn list_gitlab_branches(
    base_url: &str,
    auth: GitLabAuth<'_>,
    project_path: &str,
) -> Result<Vec<String>, String> {
    if !is_valid_gitlab_project_path(project_path) {
        return Err("invalid GitLab project path".into());
    }
    let client = gitlab_http_client()?;
    let base = base_url.trim_end_matches('/');
    let encoded = encode_project_path(project_path);
    let url = format!("{base}/api/v4/projects/{encoded}/repository/branches?per_page=100");
    let res = apply_auth(client.get(&url), auth)
        .send()
        .await
        .map_err(|e| format!("GitLab branches request failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitLab branches request returned HTTP {}",
            res.status()
        ));
    }
    let arr: Vec<serde_json::Value> = res
        .json()
        .await
        .map_err(|e| format!("invalid GitLab branches JSON: {e}"))?;
    let branches = arr
        .into_iter()
        .filter_map(|item| {
            item.get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    Ok(branches)
}

/// Registers Deployer's inbound GitLab webhook on a GitLab project via REST API v4.
pub async fn register_gitlab_webhook(
    base_url: &str,
    auth: GitLabAuth<'_>,
    project_path: &str,
    hook_url: &str,
    webhook_secret: &str,
) -> Result<u64, String> {
    if !is_valid_gitlab_project_path(project_path) {
        return Err("invalid GitLab project path".into());
    }
    let client = gitlab_http_client()?;
    let base = base_url.trim_end_matches('/');
    let encoded = encode_project_path(project_path);
    let url = format!("{base}/api/v4/projects/{encoded}/hooks");
    let payload = json!({
        "url": hook_url,
        "token": webhook_secret,
        "push_events": true,
        "tag_push_events": true,
        "releases_events": true,
        "enable_ssl_verification": hook_url.starts_with("https://"),
    });
    let res = apply_auth(client.post(&url), auth)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("GitLab webhook registration failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "GitLab webhook registration returned HTTP {}",
            res.status()
        ));
    }
    let val: serde_json::Value = res
        .json()
        .await
        .map_err(|e| format!("invalid GitLab hook response JSON: {e}"))?;
    Ok(val
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Handles `POST /v1/webhooks/gitlab` with constant-time `X-Gitlab-Token`
/// verification, supporting `Release Hook`, `Tag Push Hook`, and `Push Hook`.
pub async fn webhook_handler<B: Backends>(
    axum::extract::State(app): axum::extract::State<Arc<App<B>>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use deployer_store::NewDeploy;
    use subtle::ConstantTimeEq as _;

    let secrets = app.effective_gitlab_webhook_secrets();
    if secrets.is_empty() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    }

    if let Err(retry) = app
        .rate_limiter
        .check("webhook:gitlab", app.rate_limits.github_webhook)
    {
        tracing::warn!("GitHub/GitLab webhook rate limit exceeded");
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many requests" })),
        )
            .into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(
            &crate::ratelimit::retry_after_secs(retry).to_string(),
        ) {
            res.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        return res;
    }

    let provided_token = headers
        .get("x-gitlab-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let token_ok = provided_token.is_some_and(|tok| {
        secrets
            .iter()
            .any(|sec| bool::from(tok.as_bytes().ct_eq(sec.as_slice())))
    });
    if !token_ok {
        tracing::warn!("GitLab webhook rejected: invalid X-Gitlab-Token");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let val: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid payload" })),
            )
                .into_response();
        }
    };

    let object_kind = val
        .get("object_kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let project_path = val
        .get("project")
        .and_then(|p| p.get("path_with_namespace"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();
    if project_path.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({ "ignored": "missing project" })),
        )
            .into_response();
    }

    let actor = val
        .get("user_username")
        .or_else(|| val.get("user_name"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gitlab-webhook")
        .to_owned();

    let (trigger_kind, version, ref_to_match, tag, branch, sha) = match object_kind {
        "release" => {
            let action = val
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("create");
            if action != "create" {
                return (
                    StatusCode::OK,
                    Json(json!({ "ignored": format!("release action {action}") })),
                )
                    .into_response();
            }
            let tag_name = val
                .get("tag")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            if tag_name.is_empty() {
                return (StatusCode::OK, Json(json!({ "ignored": "empty tag" }))).into_response();
            }
            let sha = val
                .get("commit")
                .and_then(|c| c.get("id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            (
                "gitlab_release",
                tag_name.clone(),
                tag_name.clone(),
                Some(tag_name),
                None,
                sha,
            )
        }
        "tag_push" => {
            let after = val
                .get("after")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if after.chars().all(|c| c == '0') {
                return (StatusCode::OK, Json(json!({ "ignored": "tag deleted" }))).into_response();
            }
            let raw_ref = val
                .get("ref")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let Some(tag_name) = raw_ref.strip_prefix("refs/tags/") else {
                return (StatusCode::OK, Json(json!({ "ignored": "non-tag ref" }))).into_response();
            };
            let tag_name = tag_name.trim().to_owned();
            let sha = (!after.is_empty()).then(|| after.to_owned());
            (
                "gitlab_tag",
                tag_name.clone(),
                tag_name.clone(),
                Some(tag_name),
                None,
                sha,
            )
        }
        "push" => {
            let after = val
                .get("after")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if after.is_empty() || after.chars().all(|c| c == '0') {
                return (StatusCode::OK, Json(json!({ "ignored": "branch deleted" })))
                    .into_response();
            }
            let raw_ref = val
                .get("ref")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let Some(branch_name) = raw_ref.strip_prefix("refs/heads/") else {
                return (StatusCode::OK, Json(json!({ "ignored": "non-branch ref" })))
                    .into_response();
            };
            let branch_name = branch_name.trim().to_owned();
            let short_sha: String = after.chars().take(12).collect();
            (
                "gitlab_branch",
                short_sha,
                branch_name.clone(),
                None,
                Some(branch_name),
                Some(after.to_owned()),
            )
        }
        other => {
            return (
                StatusCode::OK,
                Json(json!({ "ignored": format!("event {other}") })),
            )
                .into_response();
        }
    };

    let rules = app.gitlab_triggers_for(project_path);
    let matched: Vec<GitLabTriggerRule> = rules
        .into_iter()
        .filter(|r| {
            let kind_matches = r.kind == trigger_kind
                || (r.kind == "gitlab_release" && trigger_kind == "gitlab_tag");
            let ref_matches = r
                .ref_pattern
                .as_ref()
                .is_none_or(|pat| pat.is_match(&ref_to_match));
            kind_matches && ref_matches
        })
        .collect();

    if matched.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({ "ignored": "no matching GitLab trigger" })),
        )
            .into_response();
    }

    let ts = now_secs();
    let mut dispatched = Vec::new();
    for rule in matched {
        let audit_claims = json!({
            "gitlab_event": object_kind,
            "gitlab_project": project_path,
            "gitlab_ref": ref_to_match,
            "gitlab_actor": actor,
        });
        let (proj, env, ver, sub) = (
            rule.deploy_name.clone(),
            rule.environment.clone(),
            version.clone(),
            actor.clone(),
        );
        let id = match app
            .with_store(move |s| {
                s.create_deploy(&NewDeploy {
                    project: &proj,
                    environment: &env,
                    version: &ver,
                    issuer: "gitlab-webhook",
                    subject: Some(sub.as_str()),
                    claims: &audit_claims,
                    requested_at: crate::db_time(ts),
                })
            })
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot create deploy from GitLab webhook");
                continue;
            }
        };

        let trigger = crate::TriggerContext {
            kind: trigger_kind.to_owned(),
            tag: tag.clone(),
            branch: branch.clone(),
            sha: sha.clone(),
            repo: Some(project_path.to_owned()),
        };
        tokio::spawn(crate::pipeline::run(
            Arc::clone(&app),
            crate::pipeline::Accepted {
                id,
                project: rule.deploy_name,
                environment: rule.environment,
                version: version.clone(),
                actor: actor.clone(),
                trigger,
                pinned_digest: None,
                github_deployment_id: None,
            },
        ));
        dispatched.push(id);
    }

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "accepted",
            "deploys": dispatched,
        })),
    )
        .into_response()
}
