//! Outbound email delivery for admin one-time login codes.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use deployer_config::{AdminConfig, SmtpConfig, SmtpTls, is_valid_email, is_valid_host};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};

const SMTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolved SMTP relay settings stored in SQLite (or derived from YAML defaults).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub from: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: SmtpTls,
}

impl fmt::Debug for SmtpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("tls", &self.tls)
            .finish()
    }
}

impl SmtpSettings {
    /// Resolves an `SmtpConfig` from YAML, reading the password from `password_env` if configured.
    pub fn from_config(cfg: &SmtpConfig) -> Result<Self, String> {
        let password =
            match &cfg.password_env {
                Some(var) => Some(std::env::var(var).map_err(|_| {
                    format!("SMTP password environment variable {var:?} is not set")
                })?),
                None => None,
            };
        Ok(Self {
            host: cfg.host.clone(),
            port: cfg.port,
            from: cfg.from.clone(),
            username: cfg.username.clone(),
            password,
            tls: cfg.tls,
        })
    }

    /// Validates user-supplied SMTP fields before sending or persisting.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_host(&self.host) {
            return Err("SMTP host must be a valid hostname or IPv4 address.".into());
        }
        if self.port == 0 {
            return Err("SMTP port must be between 1 and 65535.".into());
        }
        if !is_valid_email(&self.from) {
            return Err("SMTP sender (From) must be a valid email address.".into());
        }
        if self.username.is_some() != self.password.is_some() {
            return Err(
                "SMTP username and password must either both be provided or both be empty.".into(),
            );
        }
        Ok(())
    }
}

/// Sends admin authentication emails using the provided SMTP settings.
/// Replaced with an in-memory fake in tests.
pub trait Mailer: Send + Sync {
    fn send_otp(
        &self,
        smtp: &SmtpSettings,
        to: &str,
        code: &str,
        expires_minutes: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// Mailer used when the admin panel is disabled or in tests that do not exercise OTP email.
#[derive(Debug, Default)]
pub struct NoopMailer;

impl Mailer for NoopMailer {
    async fn send_otp(
        &self,
        _smtp: &SmtpSettings,
        _to: &str,
        _code: &str,
        _expires_minutes: u64,
    ) -> Result<(), String> {
        Err("email delivery is not configured".into())
    }
}

/// Production mailer backed by `lettre`, building the SMTP transport dynamically
/// from the active [`SmtpSettings`] (configured during setup or updated by an owner).
pub struct SmtpMailer {
    public_url: String,
}

impl SmtpMailer {
    pub fn new(public_url: impl Into<String>) -> Self {
        Self {
            public_url: public_url.into(),
        }
    }

    fn build_transport(smtp: &SmtpSettings) -> Result<AsyncSmtpTransport<Tokio1Executor>, String> {
        let mut builder = match smtp.tls {
            SmtpTls::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
                    .map_err(|e| format!("cannot configure STARTTLS SMTP relay: {e}"))?
            }
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
                .map_err(|e| format!("cannot configure TLS SMTP relay: {e}"))?,
            SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host),
        }
        .port(smtp.port)
        .timeout(Some(SMTP_TIMEOUT));

        if let (Some(username), Some(password)) = (&smtp.username, &smtp.password) {
            builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
        }

        Ok(builder.build())
    }
}

impl Mailer for SmtpMailer {
    async fn send_otp(
        &self,
        smtp: &SmtpSettings,
        to: &str,
        code: &str,
        expires_minutes: u64,
    ) -> Result<(), String> {
        let from: Mailbox = smtp
            .from
            .parse()
            .map_err(|e| format!("invalid SMTP From address: {e}"))?;
        let recipient: Mailbox = to
            .parse()
            .map_err(|e| format!("invalid recipient address: {e}"))?;
        let transport = Self::build_transport(smtp)?;
        let body = format!(
            "Your deployer sign-in code is: {code}\n\n\
             This code expires in {expires_minutes} minutes and can only be used once.\n\
             Origin: {}\n\n\
             If you did not request this code, you can ignore this email.\n",
            self.public_url
        );
        let message = Message::builder()
            .from(from)
            .to(recipient)
            .subject("Your deployer sign-in code")
            .body(body)
            .map_err(|e| format!("cannot build OTP email: {e}"))?;
        transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| format!("SMTP delivery failed: {e}"))
    }
}

/// Optional production mailer: active when `admin` is configured, disabled otherwise.
pub enum OptionalSmtpMailer {
    Disabled,
    Enabled(SmtpMailer),
}

impl OptionalSmtpMailer {
    pub fn from_config(admin: Option<&AdminConfig>) -> Self {
        match admin {
            Some(cfg) => Self::Enabled(SmtpMailer::new(cfg.public_url.clone())),
            None => Self::Disabled,
        }
    }
}

impl Mailer for OptionalSmtpMailer {
    async fn send_otp(
        &self,
        smtp: &SmtpSettings,
        to: &str,
        code: &str,
        expires_minutes: u64,
    ) -> Result<(), String> {
        match self {
            Self::Disabled => Err("email delivery is not configured".into()),
            Self::Enabled(mailer) => mailer.send_otp(smtp, to, code, expires_minutes).await,
        }
    }
}
