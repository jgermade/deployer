//! Outbound deploy notifications (signed JSON webhooks and Slack Incoming Webhooks).
//!
//! Delivery is best-effort: timeouts and HTTP errors are logged at `warn` level
//! and never fail a deploy.

use std::future::Future;
use std::time::Duration;

use deployer_config::{Notification, NotificationEvent};
use serde_json::json;
use sha2::{Digest as _, Sha256};

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = "deployer";

/// A terminal deploy event to deliver to matching notification destinations.
#[derive(Debug, Clone)]
pub struct DeployEvent<'a> {
    pub deploy_id: i64,
    pub project: &'a str,
    pub environment: &'a str,
    pub version: &'a str,
    pub digest: Option<&'a str>,
    pub event: NotificationEvent,
    pub actor: &'a str,
    pub error: Option<&'a str>,
}

/// Sends deploy lifecycle notifications. Replaced with a fake in tests.
pub trait Notifier: Send + Sync {
    fn notify(&self, event: &DeployEvent<'_>) -> impl Future<Output = ()> + Send;
}

/// No-op notifier for tests that do not exercise notifications.
#[derive(Debug, Default)]
pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    async fn notify(&self, _event: &DeployEvent<'_>) {}
}

enum DestinationKind {
    Webhook { secret: Option<Vec<u8>> },
    Slack,
}

struct Destination {
    url: String,
    kind: DestinationKind,
    events: Vec<NotificationEvent>,
    projects: Vec<String>,
}

impl Destination {
    fn matches(&self, event: &DeployEvent<'_>) -> bool {
        self.events.contains(&event.event)
            && (self.projects.is_empty() || self.projects.iter().any(|p| p == event.project))
    }
}

/// Production HTTP notifier supporting signed JSON webhooks and Slack Incoming Webhooks.
pub struct HttpNotifier {
    client: reqwest::Client,
    destinations: Vec<Destination>,
}

impl HttpNotifier {
    /// Builds a notifier from validated configuration, reading any `secret_env`
    /// environment variables once at startup.
    pub fn from_config(configs: &[Notification]) -> Result<Self, String> {
        Self::from_config_with_env(configs, |name| std::env::var(name).ok())
    }

    /// Builds a notifier using a custom environment-variable lookup (useful for tests).
    pub fn from_config_with_env<F>(
        configs: &[Notification],
        mut env_lookup: F,
    ) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| format!("cannot build notification HTTP client: {e}"))?;

        let mut destinations = Vec::with_capacity(configs.len());
        for cfg in configs {
            match cfg {
                Notification::Webhook {
                    url,
                    secret_env,
                    events,
                    projects,
                } => {
                    let secret = match secret_env {
                        Some(var) => {
                            let val = env_lookup(var).ok_or_else(|| {
                                format!("webhook secret environment variable {var:?} is not set")
                            })?;
                            if val.is_empty() {
                                return Err(format!(
                                    "webhook secret environment variable {var:?} is empty"
                                ));
                            }
                            Some(val.into_bytes())
                        }
                        None => None,
                    };
                    destinations.push(Destination {
                        url: url.clone(),
                        kind: DestinationKind::Webhook { secret },
                        events: events.clone(),
                        projects: projects.iter().map(|n| n.as_str().to_owned()).collect(),
                    });
                }
                Notification::Slack {
                    url,
                    events,
                    projects,
                } => {
                    destinations.push(Destination {
                        url: url.clone(),
                        kind: DestinationKind::Slack,
                        events: events.clone(),
                        projects: projects.iter().map(|n| n.as_str().to_owned()).collect(),
                    });
                }
            }
        }

        Ok(Self {
            client,
            destinations,
        })
    }

    async fn deliver(&self, dest: &Destination, event: &DeployEvent<'_>) -> Result<(), String> {
        let mut req = self
            .client
            .post(&dest.url)
            .header("Content-Type", "application/json");

        let body = match &dest.kind {
            DestinationKind::Webhook { secret } => {
                let payload = json!({
                    "event": event.event.as_str(),
                    "deploy_id": event.deploy_id,
                    "project": event.project,
                    "environment": event.environment,
                    "version": event.version,
                    "digest": event.digest,
                    "actor": event.actor,
                    "error": event.error,
                });
                let bytes = serde_json::to_vec(&payload)
                    .map_err(|e| format!("cannot serialize webhook payload: {e}"))?;
                req = req.header("X-Deployer-Event", event.event.as_str());
                if let Some(secret) = secret {
                    let sig = format!("sha256={}", hmac_sha256_hex(secret, &bytes));
                    req = req.header("X-Deployer-Signature-256", sig);
                }
                bytes
            }
            DestinationKind::Slack => {
                let text = format_slack_message(event);
                serde_json::to_vec(&json!({ "text": text }))
                    .map_err(|e| format!("cannot serialize Slack payload: {e}"))?
            }
        };

        let res = req
            .body(body)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        if !res.status().is_success() {
            return Err(format!("endpoint returned HTTP {}", res.status()));
        }
        Ok(())
    }
}

impl Notifier for HttpNotifier {
    async fn notify(&self, event: &DeployEvent<'_>) {
        for dest in &self.destinations {
            if !dest.matches(event) {
                continue;
            }
            if let Err(e) = self.deliver(dest, event).await {
                tracing::warn!(
                    deploy = event.deploy_id,
                    event = event.event.as_str(),
                    error = %e,
                    "deploy notification failed"
                );
            }
        }
    }
}

fn format_slack_message(event: &DeployEvent<'_>) -> String {
    let status = event.event.as_str();
    let digest_part = event
        .digest
        .map(|d| {
            let short = d
                .strip_prefix("sha256:")
                .map(|h| format!("sha256:{}", &h[..h.len().min(12)]))
                .unwrap_or_else(|| d.to_owned());
            format!(" ({short})")
        })
        .unwrap_or_default();
    let base = format!(
        "deployer: `{}/{}` `{}`{} — *{}* (deploy #{}, by `{}`)",
        event.project,
        event.environment,
        event.version,
        digest_part,
        status,
        event.deploy_id,
        event.actor
    );
    match event.error {
        Some(err) => format!("{base}\n> {err}"),
        None => base,
    }
}

/// Computes RFC 2104 HMAC-SHA256 and returns lowercase hex.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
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
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

#[cfg(test)]
mod tests {
    use super::hmac_sha256_hex;

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector() {
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
