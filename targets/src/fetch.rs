//! Stage 2 (`fetch`): download release archives over HTTPS or from GitHub
//! Releases using Stage 1 [`TriggerContext`] placeholders, with streaming size
//! caps and SHA-256 digest verification.

use std::time::Duration;

use deployer_config::SecretRef;
use sha2::{Digest as _, Sha256};

use crate::TriggerContext;
use crate::s3::ArtifactFile;
use crate::transform::{MAX_TRANSFORM_BYTES, sanitize_rel_path};

/// Maximum bytes downloaded for a single archive fetch (128 MiB).
pub const MAX_FETCH_BYTES: usize = MAX_TRANSFORM_BYTES;
/// Default HTTP timeout for archive fetches.
const FETCH_TIMEOUT: Duration = Duration::from_secs(120);

/// Stage 2 artifact fetch source configured on a deploy pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchSource {
    /// Download a file or archive from an HTTPS URL template (supporting
    /// `{{version}}`, `{{tag}}`, `{{branch}}`, `{{sha}}`, `{{short_sha}}`, `{{repo}}`).
    Https {
        url_template: String,
        /// Optional expected `sha256:<64-hex>` (or bare 64-hex) digest.
        expected_sha256: Option<String>,
        /// Optional stored secret sent as `Authorization: Bearer <value>`.
        /// Only the configured origin gets it: the HTTP client drops the
        /// header when a redirect leads to another host, port or scheme.
        auth_token: Option<SecretRef>,
    },
    /// Download a GitHub Release asset (`<base>/<repo>/releases/download/<tag>/<asset>`).
    GitHubRelease {
        /// `owner/repo`
        repo: String,
        /// Asset filename template (e.g. `app-{{version}}.tar.gz`).
        asset_template: String,
        /// Optional base URL override (defaults to `https://github.com`).
        base_url: Option<String>,
        /// Optional expected `sha256:<64-hex>` (or bare 64-hex) digest.
        expected_sha256: Option<String>,
        /// How long a missing asset (HTTP 404) is retried, in seconds; 0 fails
        /// at once. A `release: published` webhook can arrive before CI has
        /// uploaded the release's assets.
        asset_wait_secs: u64,
    },
}

/// Upper bound for [`FetchSource::GitHubRelease::asset_wait_secs`].
pub const MAX_ASSET_WAIT_SECS: u64 = 1800;
/// First retry delay while waiting for a release asset; doubles up to [`ASSET_RETRY_MAX`].
const ASSET_RETRY_START: Duration = Duration::from_secs(1);
const ASSET_RETRY_MAX: Duration = Duration::from_secs(30);

/// Result of a verified Stage 2 archive fetch.
#[derive(Debug, Clone)]
pub struct FetchedArchive {
    pub files: Vec<ArtifactFile>,
    /// Computed `sha256:<hex>` digest of the downloaded payload.
    pub sha256: String,
}

/// Validates that `url` uses `https://` (or `http://127.0.0.1` / `http://localhost`
/// for local development and tests).
pub fn validate_fetch_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://127.0.0.1/")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://localhost/")
    {
        return Ok(());
    }
    Err(format!(
        "fetch URL {url:?} must use https:// (http:// is only allowed for localhost/127.0.0.1)"
    ))
}

/// Resolves the concrete URL and archive filename for `source` given `ctx` and `version`.
pub fn resolve_fetch_target(
    source: &FetchSource,
    ctx: &TriggerContext,
    version: &str,
) -> Result<(String, String, Option<String>), String> {
    match source {
        FetchSource::Https {
            url_template,
            expected_sha256,
            ..
        } => {
            let url = ctx.render_template(url_template, version);
            validate_fetch_url(&url)?;
            let raw_name = url
                .split('?')
                .next()
                .unwrap_or(&url)
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("artifact.bin");
            let filename = sanitize_rel_path(raw_name)?;
            Ok((url, filename, expected_sha256.clone()))
        }
        FetchSource::GitHubRelease {
            repo,
            asset_template,
            base_url,
            expected_sha256,
            ..
        } => {
            let clean_repo = TriggerContext::clean(Some(repo))
                .ok_or_else(|| format!("invalid GitHub repository {repo:?}"))?;
            let asset = ctx.render_template(asset_template, version);
            let filename = sanitize_rel_path(&asset)?;
            let tag = ctx.tag.as_deref().unwrap_or(version);
            let base = base_url
                .as_deref()
                .map(|b| b.trim_end_matches('/'))
                .filter(|b| !b.is_empty())
                .unwrap_or("https://github.com");
            let url = format!("{base}/{clean_repo}/releases/download/{tag}/{filename}");
            validate_fetch_url(&url)?;
            Ok((url, filename, expected_sha256.clone()))
        }
    }
}

/// Downloads the archive described by `source`, enforces [`MAX_FETCH_BYTES`],
/// computes its SHA-256 digest, and verifies `expected_sha256` if set.
pub async fn fetch_archive(
    source: &FetchSource,
    ctx: &TriggerContext,
    version: &str,
) -> Result<FetchedArchive, String> {
    let (url, filename, expected_sha256) = resolve_fetch_target(source, ctx, version)?;

    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent("deployer")
        .build()
        .map_err(|e| format!("cannot build fetch HTTP client: {e}"))?;

    let wait = match source {
        FetchSource::GitHubRelease {
            asset_wait_secs, ..
        } => Duration::from_secs((*asset_wait_secs).min(MAX_ASSET_WAIT_SECS)),
        FetchSource::Https { .. } => Duration::ZERO,
    };
    let token = match source {
        FetchSource::Https {
            auth_token: Some(secret),
            ..
        } => Some(
            secret
                .resolve()
                .map_err(|e| format!("fetch access token: {e}"))?,
        ),
        _ => None,
    };
    let started = tokio::time::Instant::now();
    let mut delay = ASSET_RETRY_START;
    let mut res = loop {
        let mut req = client.get(&url);
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("fetch request to {url:?} failed: {e}"))?;
        let status = res.status();
        if status.is_success() {
            break res;
        }
        let waited = started.elapsed();
        if status != reqwest::StatusCode::NOT_FOUND || waited >= wait {
            return Err(
                if status == reqwest::StatusCode::NOT_FOUND && !wait.is_zero() {
                    format!(
                        "fetch from {url:?} still returned HTTP {status} after waiting {}s for the release asset",
                        waited.as_secs()
                    )
                } else {
                    format!("fetch from {url:?} returned HTTP {status}")
                },
            );
        }
        let pause = delay.min(wait - waited);
        tracing::info!(%url, retry_in_ms = pause.as_millis() as u64, "release asset not there yet; waiting");
        tokio::time::sleep(pause).await;
        delay = (delay * 2).min(ASSET_RETRY_MAX);
    };

    let mut bytes = Vec::new();
    let mut hasher = Sha256::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| format!("fetch stream error from {url:?}: {e}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_FETCH_BYTES {
            return Err(format!(
                "fetched archive from {url:?} exceeded {MAX_FETCH_BYTES} bytes limit"
            ));
        }
        hasher.update(&chunk);
        bytes.extend_from_slice(&chunk);
    }

    let actual_hex = hex::encode(hasher.finalize());
    let actual_digest = format!("sha256:{actual_hex}");

    if let Some(expected_raw) = expected_sha256 {
        let expected_hex = expected_raw
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(expected_raw.trim())
            .to_ascii_lowercase();
        if expected_hex != actual_hex {
            return Err(format!(
                "fetched archive SHA-256 mismatch: expected sha256:{expected_hex}, got {actual_digest}"
            ));
        }
    }

    Ok(FetchedArchive {
        files: vec![ArtifactFile {
            path: filename,
            bytes,
        }],
        sha256: actual_digest,
    })
}
