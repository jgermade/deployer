//! Outbound HTTP webhook deploy target.
//!
//! Sends a JSON POST carrying the digest-pinned artifact reference
//! (`image@sha256:...`), optionally signed with HMAC-SHA256 via
//! `X-Deployer-Signature: sha256=<hex>`. Redirects are disabled so the request
//! can never be bounced to an unintended host.

use std::time::Duration;

use reqwest::redirect::Policy;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::Job;

const MAX_ERROR_BODY_BYTES: usize = 256;

/// Computes lowercase hex HMAC-SHA256(key, msg) per RFC 2104.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// Where the HMAC signing secret comes from.
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    /// No signature header.
    None,
    /// Read from this environment variable (YAML `secret_env`).
    Env(&'a str),
    /// A value the server already resolved (Keys → Secrets).
    Stored(&'a str),
}

pub async fn run(
    url: &str,
    secret: Secret<'_>,
    job: &Job,
    timeout: Duration,
) -> Result<(), String> {
    let secret = match secret {
        Secret::Env(var) => {
            let val = std::env::var(var)
                .map_err(|_| format!("webhook target secret env var {var:?} is not set"))?;
            if val.is_empty() {
                return Err(format!("webhook target secret env var {var:?} is empty"));
            }
            Some(val.into_bytes())
        }
        Secret::Stored(val) => Some(val.as_bytes().to_vec()),
        Secret::None => None,
    };

    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .user_agent("deployer")
        .build()
        .map_err(|e| format!("cannot build webhook HTTP client: {e}"))?;

    let payload = json!({
        "deploy_id": job.deploy_id,
        "project": job.project,
        "environment": job.environment,
        "version": job.version,
        "image": job.reference(),
        "digest": job.digest,
        "trigger": job.trigger.to_json(),
    });
    let body = serde_json::to_vec(&payload)
        .map_err(|e| format!("cannot serialize webhook payload: {e}"))?;

    let mut req = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("x-deployer-event", "deploy")
        .header("x-deployer-delivery", job.deploy_id.to_string())
        .body(body.clone());

    if let Some(secret) = secret {
        let sig = hmac_sha256_hex(&secret, &body);
        req = req.header("x-deployer-signature", format!("sha256={sig}"));
    }

    let res = req
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;

    let status = res.status();
    if status.is_success() {
        return Ok(());
    }

    let snippet = res
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(MAX_ERROR_BODY_BYTES)
        .collect::<String>();
    if snippet.trim().is_empty() {
        Err(format!("webhook returned HTTP {status}"))
    } else {
        Err(format!(
            "webhook returned HTTP {status}: {}",
            snippet.trim()
        ))
    }
}
