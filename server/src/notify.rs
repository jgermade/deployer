//! Outbound deploy notifications: signed JSON webhooks and messaging apps
//! (Slack, Microsoft Teams, Discord, Google Chat and Telegram).
//!
//! Delivery is best-effort: timeouts and HTTP errors are logged at `warn` level
//! and never fail a deploy.

use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use deployer_config::{DEFAULT_TELEGRAM_API_BASE, Notification, NotificationEvent};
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

    /// Replaces the channels saved in the admin panel (delivered next to the YAML ones).
    fn set_ui_channels(&self, _channels: &[UiChannel]) {}
}

/// A notification channel saved in the admin panel.
#[derive(Debug, Clone)]
pub struct UiChannel {
    pub name: String,
    /// `webhook`, `slack`, `teams`, `discord`, `google_chat` or `telegram`.
    pub kind: String,
    /// Webhook URL (unused for Telegram).
    pub url: String,
    /// HMAC secret (webhook) or bot token (Telegram).
    pub secret: Option<String>,
    /// Telegram chat ID or `@channel`.
    pub chat_id: Option<String>,
    pub events: Vec<NotificationEvent>,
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
    Teams,
    Discord,
    GoogleChat,
    Telegram { chat_id: String },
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

/// Production HTTP notifier for signed JSON webhooks and messaging-app webhooks.
pub struct HttpNotifier {
    client: reqwest::Client,
    destinations: Vec<Destination>,
    /// Channels saved in the admin panel; swapped whole on every save.
    ui: RwLock<Arc<Vec<Destination>>>,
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
            let (url, kind) = match cfg {
                Notification::Webhook {
                    url, secret_env, ..
                } => {
                    let secret = match secret_env {
                        Some(var) => Some(read_secret_env(&mut env_lookup, var, "webhook secret")?),
                        None => None,
                    };
                    (url.clone(), DestinationKind::Webhook { secret })
                }
                Notification::Slack { url, .. } => (url.clone(), DestinationKind::Slack),
                Notification::Teams { url, .. } => (url.clone(), DestinationKind::Teams),
                Notification::Discord { url, .. } => (url.clone(), DestinationKind::Discord),
                Notification::GoogleChat { url, .. } => (url.clone(), DestinationKind::GoogleChat),
                Notification::Telegram {
                    bot_token_env,
                    chat_id,
                    api_base,
                    ..
                } => {
                    let token =
                        read_secret_env(&mut env_lookup, bot_token_env, "Telegram bot token")?;
                    let token = String::from_utf8(token)
                        .map_err(|_| "Telegram bot token is not valid UTF-8".to_owned())?;
                    (
                        telegram_url(api_base, &token)
                            .map_err(|e| format!("{e} (from {bot_token_env:?})"))?,
                        DestinationKind::Telegram {
                            chat_id: chat_id.clone(),
                        },
                    )
                }
            };
            destinations.push(Destination {
                url,
                kind,
                events: cfg.events().to_vec(),
                projects: cfg
                    .projects()
                    .iter()
                    .map(|n| n.as_str().to_owned())
                    .collect(),
            });
        }

        Ok(Self {
            client,
            destinations,
            ui: RwLock::default(),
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
            DestinationKind::Slack | DestinationKind::GoogleChat => {
                to_json(&json!({ "text": format_markdown_message(event) }))?
            }
            DestinationKind::Teams => to_json(&json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [{
                            "type": "TextBlock",
                            "text": format_plain_message(event),
                            "wrap": true
                        }]
                    }
                }]
            }))?,
            DestinationKind::Discord => to_json(&json!({
                "content": truncate_chars(&format_plain_message(event), 2000),
                "allowed_mentions": { "parse": [] }
            }))?,
            DestinationKind::Telegram { chat_id } => to_json(&json!({
                "chat_id": chat_id,
                "text": truncate_chars(&format_plain_message(event), 4096),
                "disable_web_page_preview": true
            }))?,
        };

        // Messaging webhook URLs embed their credential (and Telegram's carries the
        // bot token), so errors are reported without the URL.
        let res = req
            .body(body)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed: {}", e.without_url()))?;
        if !res.status().is_success() {
            return Err(format!("endpoint returned HTTP {}", res.status()));
        }
        Ok(())
    }
}

impl Notifier for HttpNotifier {
    async fn notify(&self, event: &DeployEvent<'_>) {
        let ui = Arc::clone(&self.ui.read().unwrap_or_else(|e| e.into_inner()));
        for dest in self.destinations.iter().chain(ui.iter()) {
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

    fn set_ui_channels(&self, channels: &[UiChannel]) {
        let mut next = Vec::with_capacity(channels.len());
        for ch in channels {
            match ui_destination(ch) {
                Ok(d) => next.push(d),
                // Only the channel name: never its URL or token.
                Err(e) => {
                    tracing::warn!(channel = %ch.name, error = %e, "skipping notification channel")
                }
            }
        }
        *self.ui.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
    }
}

impl HttpNotifier {
    /// Number of admin-panel channels currently delivered to.
    pub fn ui_channel_count(&self) -> usize {
        self.ui.read().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Turns an admin-panel channel into a destination; `Err` says what is wrong.
fn ui_destination(ch: &UiChannel) -> Result<Destination, String> {
    let secret = ch.secret.as_deref().filter(|v| !v.is_empty());
    let (url, kind) = match ch.kind.as_str() {
        "webhook" => (
            ch.url.clone(),
            DestinationKind::Webhook {
                secret: secret.map(|v| v.as_bytes().to_vec()),
            },
        ),
        "slack" => (ch.url.clone(), DestinationKind::Slack),
        "teams" => (ch.url.clone(), DestinationKind::Teams),
        "discord" => (ch.url.clone(), DestinationKind::Discord),
        "google_chat" => (ch.url.clone(), DestinationKind::GoogleChat),
        "telegram" => {
            let token = secret.ok_or("missing bot token")?;
            let chat_id = ch.chat_id.clone().ok_or("missing chat ID")?;
            (
                telegram_url(DEFAULT_TELEGRAM_API_BASE, token)?,
                DestinationKind::Telegram { chat_id },
            )
        }
        other => return Err(format!("unknown kind {other:?}")),
    };
    if !matches!(kind, DestinationKind::Telegram { .. })
        && !(url.starts_with("https://") || url.starts_with("http://"))
    {
        return Err("URL must start with http:// or https://".to_owned());
    }
    Ok(Destination {
        url,
        kind,
        events: ch.events.clone(),
        projects: Vec::new(),
    })
}

fn telegram_url(api_base: &str, token: &str) -> Result<String, String> {
    if token.is_empty()
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-'))
    {
        return Err("Telegram bot token has unexpected characters".to_owned());
    }
    Ok(format!("{api_base}/bot{token}/sendMessage"))
}

fn read_secret_env<F>(env_lookup: &mut F, var: &str, what: &str) -> Result<Vec<u8>, String>
where
    F: FnMut(&str) -> Option<String>,
{
    let val =
        env_lookup(var).ok_or_else(|| format!("{what} environment variable {var:?} is not set"))?;
    if val.is_empty() {
        return Err(format!("{what} environment variable {var:?} is empty"));
    }
    Ok(val.into_bytes())
}

fn to_json(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| format!("cannot serialize notification payload: {e}"))
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((idx, _)) => text[..idx].to_owned(),
        None => text.to_owned(),
    }
}

fn short_digest(event: &DeployEvent<'_>) -> String {
    event
        .digest
        .map(|d| {
            let short = d
                .strip_prefix("sha256:")
                .map(|h| format!("sha256:{}", &h[..h.len().min(12)]))
                .unwrap_or_else(|| d.to_owned());
            format!(" ({short})")
        })
        .unwrap_or_default()
}

/// Plain-text message for apps whose markup differs (Teams, Discord, Telegram).
fn format_plain_message(event: &DeployEvent<'_>) -> String {
    let base = format!(
        "deployer: {}/{} {}{} — {} (deploy #{}, by {})",
        event.project,
        event.environment,
        event.version,
        short_digest(event),
        event.event.as_str(),
        event.deploy_id,
        event.actor
    );
    match event.error {
        Some(err) => format!("{base}\n{err}"),
        None => base,
    }
}

/// Slack / Google Chat message (`*bold*`, `` `code` ``).
fn format_markdown_message(event: &DeployEvent<'_>) -> String {
    let status = event.event.as_str();
    let digest_part = short_digest(event);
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
    use super::{hmac_sha256_hex, truncate_chars};

    #[test]
    fn truncate_chars_respects_char_boundaries() {
        assert_eq!(truncate_chars("héllo", 2), "hé");
        assert_eq!(truncate_chars("hi", 10), "hi");
        assert_eq!(truncate_chars("—x", 1), "—");
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector() {
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
