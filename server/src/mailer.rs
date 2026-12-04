//! Outbound email delivery for admin one-time login codes.

use std::future::Future;

use deployer_config::{AdminConfig, SmtpTls};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// Sends admin authentication emails. Replaced with an in-memory fake in tests.
pub trait Mailer: Send + Sync {
    fn send_otp(
        &self,
        to: &str,
        code: &str,
        expires_minutes: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// Mailer used when the admin panel is disabled or in tests that do not exercise OTP email.
#[derive(Debug, Default)]
pub struct NoopMailer;

impl Mailer for NoopMailer {
    async fn send_otp(&self, _to: &str, _code: &str, _expires_minutes: u64) -> Result<(), String> {
        Err("email delivery is not configured".into())
    }
}

/// Production mailer backed by an SMTP relay via `lettre`.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    public_url: String,
}

impl SmtpMailer {
    /// Builds an SMTP transport from the validated `admin` configuration.
    /// Reads the SMTP password from the configured environment variable, if any.
    pub fn from_config(admin: &AdminConfig) -> Result<Self, String> {
        let smtp = &admin.smtp;
        let from: Mailbox = smtp
            .from
            .parse()
            .map_err(|e| format!("invalid admin.smtp.from address: {e}"))?;

        let mut builder = match smtp.tls {
            SmtpTls::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
                    .map_err(|e| format!("cannot configure STARTTLS SMTP relay: {e}"))?
            }
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
                .map_err(|e| format!("cannot configure TLS SMTP relay: {e}"))?,
            SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host),
        }
        .port(smtp.port);

        if let (Some(username), Some(password_env)) = (&smtp.username, &smtp.password_env) {
            let password = std::env::var(password_env).map_err(|_| {
                format!("SMTP password environment variable {password_env:?} is not set")
            })?;
            builder = builder.credentials(Credentials::new(username.clone(), password));
        }

        Ok(Self {
            transport: builder.build(),
            from,
            public_url: admin.public_url.clone(),
        })
    }
}

impl Mailer for SmtpMailer {
    async fn send_otp(&self, to: &str, code: &str, expires_minutes: u64) -> Result<(), String> {
        let recipient: Mailbox = to
            .parse()
            .map_err(|e| format!("invalid recipient address: {e}"))?;
        let body = format!(
            "Your deployer sign-in code is: {code}\n\n\
             This code expires in {expires_minutes} minutes and can only be used once.\n\
             Origin: {}\n\n\
             If you did not request this code, you can ignore this email.\n",
            self.public_url
        );
        let message = Message::builder()
            .from(self.from.clone())
            .to(recipient)
            .subject("Your deployer sign-in code")
            .body(body)
            .map_err(|e| format!("cannot build OTP email: {e}"))?;
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| format!("SMTP delivery failed: {e}"))
    }
}

/// Optional production mailer: active when `admin` is configured, disabled otherwise.
pub enum OptionalSmtpMailer {
    Disabled,
    Enabled(Box<SmtpMailer>),
}

impl OptionalSmtpMailer {
    pub fn from_config(admin: Option<&AdminConfig>) -> Result<Self, String> {
        match admin {
            Some(cfg) => Ok(Self::Enabled(Box::new(SmtpMailer::from_config(cfg)?))),
            None => Ok(Self::Disabled),
        }
    }
}

impl Mailer for OptionalSmtpMailer {
    async fn send_otp(&self, to: &str, code: &str, expires_minutes: u64) -> Result<(), String> {
        match self {
            Self::Disabled => Err("email delivery is not configured".into()),
            Self::Enabled(mailer) => mailer.send_otp(to, code, expires_minutes).await,
        }
    }
}
