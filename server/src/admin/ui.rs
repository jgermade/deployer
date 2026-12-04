//! Server-rendered HTML views and embedded static assets for the admin panel.
//!
//! No inline scripts or styles are emitted, allowing a strict Content-Security-Policy.
//! Every dynamic string is HTML-escaped before interpolation.

use std::fmt::Write as _;

use deployer_config::{AdminRole, SmtpTls};
use deployer_store::{AdminPasskeyRecord, AdminUser, DenialRecord, DeployRecord, Status};

use crate::mailer::SmtpSettings;

pub(crate) const ADMIN_CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --card: #ffffff;
  --border: #dcdfe4;
  --text: #172b4d;
  --muted: #5e6c84;
  --accent: #0c66e4;
  --accent-hover: #0055cc;
  --danger: #c9372c;
  --danger-hover: #ae2e24;
  --ok-bg: #dcfff1;
  --ok-fg: #164b35;
  --err-bg: #ffeceb;
  --err-fg: #5d1f1a;
  --warn-bg: #fff7d6;
  --warn-fg: #533f04;
  --neutral-bg: #ebecf0;
  --neutral-fg: #42526e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #101214;
    --card: #1d2125;
    --border: #323940;
    --text: #dee4ea;
    --muted: #9fadbc;
    --accent: #579dff;
    --accent-hover: #85b8ff;
    --danger: #f87168;
    --danger-hover: #fd9891;
    --ok-bg: #164b35;
    --ok-fg: #baf3db;
    --err-bg: #5d1f1a;
    --err-fg: #ffd5d2;
    --warn-bg: #533f04;
    --warn-fg: #f8e6a0;
    --neutral-bg: #2c333a;
    --neutral-fg: #b6c2cf;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.88em;
}
.topbar {
  background: var(--card);
  border-bottom: 1px solid var(--border);
  padding: 0.75rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
.topbar-brand { font-weight: 700; font-size: 1.05rem; color: var(--text); }
.topbar-nav { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }
.topbar-user { color: var(--muted); font-size: 0.9rem; }
.container { max-width: 1120px; margin: 1.5rem auto; padding: 0 1.25rem; }
.login-wrap { max-width: 440px; margin: 3rem auto; padding: 0 1rem; }
.setup-wrap { max-width: 560px; margin: 2.5rem auto; padding: 0 1rem; }
.form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.25rem;
  margin-bottom: 1.25rem;
}
h1 { font-size: 1.4rem; margin: 0 0 0.75rem; }
h2 { font-size: 1.1rem; margin: 0 0 0.75rem; }
.muted { color: var(--muted); font-size: 0.9rem; }
.flash {
  padding: 0.75rem 1rem;
  border-radius: 6px;
  margin-bottom: 1rem;
  border: 1px solid var(--border);
  background: var(--neutral-bg);
  color: var(--neutral-fg);
}
.flash.ok { background: var(--ok-bg); color: var(--ok-fg); border-color: transparent; }
.flash.err { background: var(--err-bg); color: var(--err-fg); border-color: transparent; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 1rem;
  margin-bottom: 1.25rem;
}
.env-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem;
}
.env-title { font-weight: 600; margin-bottom: 0.35rem; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td {
  text-align: left;
  padding: 0.55rem 0.6rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.03em; }
.table-wrap { overflow-x: auto; }
.pill {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
}
.pill-succeeded { background: var(--ok-bg); color: var(--ok-fg); }
.pill-failed { background: var(--err-bg); color: var(--err-fg); }
.pill-canceled { background: var(--neutral-bg); color: var(--neutral-fg); }
.pill-active { background: var(--warn-bg); color: var(--warn-fg); }
.pill-owner { background: var(--ok-bg); color: var(--ok-fg); }
.pill-admin { background: var(--warn-bg); color: var(--warn-fg); }
.pill-member { background: var(--neutral-bg); color: var(--neutral-fg); }
label { display: block; font-size: 0.88rem; font-weight: 600; margin-bottom: 0.3rem; }
input[type="email"], input[type="text"], input[type="password"], input[type="number"], select {
  width: 100%;
  padding: 0.55rem 0.7rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--text);
  font-size: 0.95rem;
  margin-bottom: 0.75rem;
}
.inline-form { display: inline-flex; align-items: center; gap: 0.4rem; margin: 0; }
.inline-form input[type="text"], .inline-form select { width: auto; min-width: 120px; margin: 0; padding: 0.3rem 0.5rem; font-size: 0.85rem; }
button, .btn {
  display: inline-block;
  padding: 0.5rem 0.9rem;
  border: 1px solid transparent;
  border-radius: 6px;
  background: var(--accent);
  color: #ffffff;
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
}
button:hover, .btn:hover { background: var(--accent-hover); text-decoration: none; }
button.secondary {
  background: transparent;
  color: var(--text);
  border-color: var(--border);
}
button.secondary:hover { background: var(--neutral-bg); }
button.danger { background: var(--danger); }
button.danger:hover { background: var(--danger-hover); }
button.sm { padding: 0.28rem 0.6rem; font-size: 0.8rem; }
.row-actions { display: flex; gap: 0.4rem; flex-wrap: wrap; }
.divider { border: 0; border-top: 1px solid var(--border); margin: 1.1rem 0; }
.status-msg { margin-top: 0.6rem; font-size: 0.88rem; min-height: 1.2em; }
.status-msg.err { color: var(--danger); }
.filter-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin-bottom: 0.9rem; }
.filter-bar select { width: auto; min-width: 130px; margin: 0; padding: 0.35rem 0.55rem; font-size: 0.85rem; }
.meta-list { display: grid; grid-template-columns: 160px 1fr; gap: 0.45rem 1rem; margin: 0; }
.meta-list dt { color: var(--muted); font-weight: 600; font-size: 0.88rem; }
.meta-list dd { margin: 0; word-break: break-word; }
"#;

pub(crate) const ADMIN_JS: &str = r#"
(function () {
  "use strict";

  function b64urlToBytes(b64url) {
    const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function prepareCreationOptions(publicKey) {
    publicKey.challenge = b64urlToBytes(publicKey.challenge);
    publicKey.user.id = b64urlToBytes(publicKey.user.id);
    if (Array.isArray(publicKey.excludeCredentials)) {
      publicKey.excludeCredentials = publicKey.excludeCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64urlToBytes(c.id) });
      });
    }
    return publicKey;
  }

  function prepareRequestOptions(publicKey) {
    publicKey.challenge = b64urlToBytes(publicKey.challenge);
    if (Array.isArray(publicKey.allowCredentials)) {
      publicKey.allowCredentials = publicKey.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64urlToBytes(c.id) });
      });
    }
    return publicKey;
  }

  function setStatus(el, msg, isErr) {
    if (!el) return;
    el.textContent = msg;
    el.className = isErr ? "status-msg err" : "status-msg muted";
  }

  // Passkey login on /login
  const passkeyLoginBtn = document.getElementById("passkey-login-btn");
  if (passkeyLoginBtn) {
    passkeyLoginBtn.addEventListener("click", async function () {
      const emailInput = document.getElementById("login-email");
      const statusEl = document.getElementById("passkey-login-status");
      const email = emailInput ? emailInput.value.trim() : "";
      if (!email) {
        setStatus(statusEl, "Enter your admin email address first.", true);
        return;
      }
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus(statusEl, "Passkeys are not supported in this browser.", true);
        return;
      }
      try {
        setStatus(statusEl, "Waiting for passkey...", false);
        const startRes = await fetch("/auth/passkey/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: email }),
        });
        const startData = await startRes.json();
        if (!startRes.ok) {
          setStatus(statusEl, startData.error || "Cannot start passkey sign-in.", true);
          return;
        }
        const publicKey = prepareRequestOptions(startData.options.publicKey);
        const assertion = await navigator.credentials.get({ publicKey: publicKey });
        const payload = {
          challenge_id: startData.challenge_id,
          credential: {
            id: assertion.id,
            rawId: bytesToB64url(assertion.rawId),
            type: assertion.type,
            response: {
              authenticatorData: bytesToB64url(assertion.response.authenticatorData),
              clientDataJSON: bytesToB64url(assertion.response.clientDataJSON),
              signature: bytesToB64url(assertion.response.signature),
              userHandle: assertion.response.userHandle
                ? bytesToB64url(assertion.response.userHandle)
                : null,
            },
            extensions: assertion.getClientExtensionResults ? assertion.getClientExtensionResults() : {},
          },
        };
        const finishRes = await fetch("/auth/passkey/finish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const finishData = await finishRes.json();
        if (!finishRes.ok) {
          setStatus(statusEl, finishData.error || "Passkey verification failed.", true);
          return;
        }
        window.location.href = finishData.redirect || "/";
      } catch (err) {
        setStatus(statusEl, (err && err.message) || "Passkey sign-in canceled.", true);
      }
    });
  }

  // Passkey registration on /passkeys
  const registerBtn = document.getElementById("passkey-register-btn");
  if (registerBtn) {
    registerBtn.addEventListener("click", async function () {
      const nameInput = document.getElementById("passkey-name");
      const csrfInput = document.getElementById("passkey-csrf");
      const statusEl = document.getElementById("passkey-register-status");
      const name = (nameInput ? nameInput.value.trim() : "") || "Passkey";
      const csrf = csrfInput ? csrfInput.value : "";
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus(statusEl, "Passkeys are not supported in this browser.", true);
        return;
      }
      try {
        setStatus(statusEl, "Touch your authenticator to register...", false);
        const startRes = await fetch("/passkeys/register/start", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: "{}",
        });
        const startData = await startRes.json();
        if (!startRes.ok) {
          setStatus(statusEl, startData.error || "Cannot start passkey registration.", true);
          return;
        }
        const publicKey = prepareCreationOptions(startData.options.publicKey);
        const credential = await navigator.credentials.create({ publicKey: publicKey });
        const payload = {
          challenge_id: startData.challenge_id,
          name: name,
          credential: {
            id: credential.id,
            rawId: bytesToB64url(credential.rawId),
            type: credential.type,
            response: {
              attestationObject: bytesToB64url(credential.response.attestationObject),
              clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
              transports: credential.response.getTransports
                ? credential.response.getTransports()
                : undefined,
            },
            extensions: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
          },
        };
        const finishRes = await fetch("/passkeys/register/finish", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(payload),
        });
        const finishData = await finishRes.json();
        if (!finishRes.ok) {
          setStatus(statusEl, finishData.error || "Passkey registration failed.", true);
          return;
        }
        window.location.href = "/passkeys?msg=Passkey+registered";
      } catch (err) {
        setStatus(statusEl, (err && err.message) || "Passkey registration canceled.", true);
      }
    });
  }
})();
"#;

pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn short_digest(digest: Option<&str>) -> String {
    match digest {
        Some(d) => {
            if let Some(hex) = d.strip_prefix("sha256:") {
                let prefix: String = hex.chars().take(12).collect();
                format!("sha256:{prefix}…")
            } else {
                d.chars().take(19).collect()
            }
        }
        None => "—".into(),
    }
}

fn status_pill(status: Status) -> &'static str {
    match status {
        Status::Succeeded => "<span class=\"pill pill-succeeded\">succeeded</span>",
        Status::Failed => "<span class=\"pill pill-failed\">failed</span>",
        Status::Canceled => "<span class=\"pill pill-canceled\">canceled</span>",
        Status::Queued => "<span class=\"pill pill-active\">queued</span>",
        Status::Resolving => "<span class=\"pill pill-active\">resolving</span>",
        Status::Verifying => "<span class=\"pill pill-active\">verifying</span>",
        Status::Deploying => "<span class=\"pill pill-active\">deploying</span>",
    }
}

fn render_flash(msg: Option<&str>, err: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(m) = msg
        && !m.is_empty()
    {
        let _ = write!(out, "<div class=\"flash ok\">{}</div>", escape_html(m));
    }
    if let Some(e) = err
        && !e.is_empty()
    {
        let _ = write!(out, "<div class=\"flash err\">{}</div>", escape_html(e));
    }
    out
}

fn layout(title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n\
         <html lang=\"en\">\n\
         <head>\n\
           <meta charset=\"utf-8\">\n\
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
           <title>{title} — deployer</title>\n\
           <link rel=\"stylesheet\" href=\"/assets/admin.css\">\n\
         </head>\n\
         <body>\n\
           {body}\n\
           <script src=\"/assets/admin.js\" defer></script>\n\
         </body>\n\
         </html>\n",
        title = escape_html(title)
    )
}

fn role_pill(role: AdminRole) -> &'static str {
    match role {
        AdminRole::Owner => "<span class=\"pill pill-owner\">owner</span>",
        AdminRole::Admin => "<span class=\"pill pill-admin\">admin</span>",
        AdminRole::Member => "<span class=\"pill pill-member\">member</span>",
    }
}

fn tls_options(selected: SmtpTls) -> String {
    let mut out = String::new();
    for (val, label, tls) in [
        ("starttls", "STARTTLS (587)", SmtpTls::Starttls),
        ("tls", "Implicit TLS (465)", SmtpTls::Tls),
        ("none", "None (local / Mailpit)", SmtpTls::None),
    ] {
        let sel = if tls == selected { " selected" } else { "" };
        let _ = write!(out, "<option value=\"{val}\"{sel}>{label}</option>");
    }
    out
}

fn role_options(selected: AdminRole) -> String {
    let mut out = String::new();
    for (val, label, role) in [
        ("member", "member", AdminRole::Member),
        ("admin", "admin", AdminRole::Admin),
        ("owner", "owner", AdminRole::Owner),
    ] {
        let sel = if role == selected { " selected" } else { "" };
        let _ = write!(out, "<option value=\"{val}\"{sel}>{label}</option>");
    }
    out
}

fn topbar(email: &str, role: AdminRole, csrf_token: &str) -> String {
    let owner_links = if role == AdminRole::Owner {
        "<a href=\"/users\">Users</a>\n<a href=\"/settings\">Settings</a>\n"
    } else {
        ""
    };
    format!(
        "<header class=\"topbar\">\n\
           <a class=\"topbar-brand\" href=\"/\">deployer</a>\n\
           <nav class=\"topbar-nav\">\n\
             <a href=\"/\">Dashboard</a>\n\
             <a href=\"/passkeys\">Passkeys</a>\n\
             {owner_links}\
             <span class=\"topbar-user\">{email} {role_badge}</span>\n\
             <form class=\"inline-form\" method=\"post\" action=\"/auth/logout\">\n\
               <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\n\
               <button type=\"submit\" class=\"secondary sm\">Sign out</button>\n\
             </form>\n\
           </nav>\n\
         </header>\n",
        owner_links = owner_links,
        email = escape_html(email),
        role_badge = role_pill(role),
        csrf = escape_html(csrf_token)
    )
}

pub(crate) fn login_page(
    email_prefill: Option<&str>,
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let email = escape_html(email_prefill.unwrap_or(""));
    let flash = render_flash(msg, err);
    let body = format!(
        "<main class=\"login-wrap\">\n\
           <div class=\"card\">\n\
             <h1>deployer admin</h1>\n\
             <p class=\"muted\">Sign in with a passkey or request a one-time code by email.</p>\n\
             {flash}\n\
             <form method=\"post\" action=\"/auth/otp/request\">\n\
               <label for=\"login-email\">Email</label>\n\
               <input id=\"login-email\" name=\"email\" type=\"email\" required autocomplete=\"username webauthn\" value=\"{email}\" placeholder=\"ops@example.com\">\n\
               <div class=\"row-actions\">\n\
                 <button type=\"button\" id=\"passkey-login-btn\">Sign in with passkey</button>\n\
                 <button type=\"submit\" class=\"secondary\">Send email code</button>\n\
               </div>\n\
               <div id=\"passkey-login-status\" class=\"status-msg muted\"></div>\n\
             </form>\n\
             <hr class=\"divider\">\n\
             <form method=\"post\" action=\"/auth/otp/verify\">\n\
               <h2>Have a one-time code?</h2>\n\
               <label for=\"otp-email\">Email</label>\n\
               <input id=\"otp-email\" name=\"email\" type=\"email\" required autocomplete=\"username\" value=\"{email}\" placeholder=\"ops@example.com\">\n\
               <label for=\"otp-code\">6-digit code</label>\n\
               <input id=\"otp-code\" name=\"code\" type=\"text\" required inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"123456\">\n\
               <button type=\"submit\">Verify code</button>\n\
             </form>\n\
           </div>\n\
         </main>"
    );
    layout("Sign in", &body)
}

pub(crate) struct SetupView<'a> {
    pub pending_email: Option<&'a str>,
    pub owner_email: &'a str,
    pub smtp_host: &'a str,
    pub smtp_port: u16,
    pub smtp_from: &'a str,
    pub smtp_username: &'a str,
    pub smtp_tls: SmtpTls,
    pub msg: Option<&'a str>,
    pub err: Option<&'a str>,
}

pub(crate) fn setup_page(view: &SetupView<'_>) -> String {
    let flash = render_flash(view.msg, view.err);
    let verify_card = match view.pending_email {
        Some(email) => format!(
            "<div class=\"card\">\n\
               <h2>Step 2: Verify owner email &amp; SMTP</h2>\n\
               <p class=\"muted\">Enter the 6-digit code sent to <strong>{email}</strong> to confirm SMTP delivery and activate your owner account.</p>\n\
               <form method=\"post\" action=\"/setup/verify\">\n\
                 <label for=\"setup-code\">6-digit verification code</label>\n\
                 <input id=\"setup-code\" name=\"code\" type=\"text\" required inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"123456\">\n\
                 <button type=\"submit\">Verify &amp; complete setup</button>\n\
               </form>\n\
             </div>\n",
            email = escape_html(email),
        ),
        None => String::new(),
    };

    let body = format!(
        "<main class=\"setup-wrap\">\n\
           {flash}\n\
           {verify_card}\n\
           <div class=\"card\">\n\
             <h1>Initial setup</h1>\n\
             <p class=\"muted\">No owner account exists yet. Enter the one-time setup token printed in the server terminal, your owner email, and the SMTP relay settings. Deployer will send a 6-digit code to verify SMTP delivery before activating the owner account.</p>\n\
             <form method=\"post\" action=\"/setup/start\">\n\
               <label for=\"setup-token\">Setup token (from terminal)</label>\n\
               <input id=\"setup-token\" name=\"setup_token\" type=\"text\" required autocomplete=\"off\" placeholder=\"Paste token from server logs\">\n\
               <label for=\"owner-email\">Owner email</label>\n\
               <input id=\"owner-email\" name=\"owner_email\" type=\"email\" required value=\"{owner_email}\" placeholder=\"owner@example.com\">\n\
               <hr class=\"divider\">\n\
               <h2>SMTP settings</h2>\n\
               <div class=\"form-row\">\n\
                 <div>\n\
                   <label for=\"smtp-host\">SMTP host</label>\n\
                   <input id=\"smtp-host\" name=\"smtp_host\" type=\"text\" required value=\"{host}\" placeholder=\"127.0.0.1\">\n\
                 </div>\n\
                 <div>\n\
                   <label for=\"smtp-port\">SMTP port</label>\n\
                   <input id=\"smtp-port\" name=\"smtp_port\" type=\"number\" min=\"1\" max=\"65535\" required value=\"{port}\">\n\
                 </div>\n\
               </div>\n\
               <div class=\"form-row\">\n\
                 <div>\n\
                   <label for=\"smtp-tls\">TLS mode</label>\n\
                   <select id=\"smtp-tls\" name=\"smtp_tls\">{tls_opts}</select>\n\
                 </div>\n\
                 <div>\n\
                   <label for=\"smtp-from\">From address</label>\n\
                   <input id=\"smtp-from\" name=\"smtp_from\" type=\"email\" required value=\"{from}\" placeholder=\"deployer@example.com\">\n\
                 </div>\n\
               </div>\n\
               <div class=\"form-row\">\n\
                 <div>\n\
                   <label for=\"smtp-username\">SMTP username (optional)</label>\n\
                   <input id=\"smtp-username\" name=\"smtp_username\" type=\"text\" autocomplete=\"off\" value=\"{username}\">\n\
                 </div>\n\
                 <div>\n\
                   <label for=\"smtp-password\">SMTP password (optional)</label>\n\
                   <input id=\"smtp-password\" name=\"smtp_password\" type=\"password\" autocomplete=\"new-password\">\n\
                 </div>\n\
               </div>\n\
               <button type=\"submit\">Send verification code</button>\n\
             </form>\n\
           </div>\n\
         </main>",
        owner_email = escape_html(view.owner_email),
        host = escape_html(view.smtp_host),
        port = view.smtp_port,
        tls_opts = tls_options(view.smtp_tls),
        from = escape_html(view.smtp_from),
        username = escape_html(view.smtp_username),
    );
    layout("Setup", &body)
}

pub(crate) struct EnvironmentSummary {
    pub project: String,
    pub environment: String,
    pub current: Option<DeployRecord>,
}

pub(crate) struct DashboardView<'a> {
    pub email: &'a str,
    pub role: AdminRole,
    pub csrf_token: &'a str,
    pub environments: &'a [EnvironmentSummary],
    pub deploys: &'a [DeployRecord],
    pub denials: &'a [DenialRecord],
    pub passkey_count: usize,
    pub projects: &'a [String],
    pub env_names: &'a [String],
    pub filter_project: Option<&'a str>,
    pub filter_env: Option<&'a str>,
    pub filter_status: Option<Status>,
    pub msg: Option<&'a str>,
    pub err: Option<&'a str>,
}

pub(crate) fn dashboard_page(view: &DashboardView<'_>) -> String {
    let DashboardView {
        email,
        role,
        csrf_token,
        environments,
        deploys,
        denials,
        passkey_count,
        projects,
        env_names,
        filter_project,
        filter_env,
        filter_status,
        msg,
        err,
    } = *view;
    let can_operate = role >= AdminRole::Admin;
    let mut body = topbar(email, role, csrf_token);
    body.push_str("<main class=\"container\">");
    body.push_str(&render_flash(msg, err));

    if passkey_count == 0 {
        body.push_str(
            "<div class=\"flash\">No passkey registered yet. \
             <a href=\"/passkeys\">Register a passkey</a> for faster sign-in; email OTP stays available as recovery.</div>",
        );
    }

    body.push_str("<h1>Environments</h1><div class=\"grid\">");
    for env in environments {
        let _ = write!(
            body,
            "<div class=\"env-card\"><div class=\"env-title\">{} / {}</div>",
            escape_html(&env.project),
            escape_html(&env.environment)
        );
        match &env.current {
            Some(cur) => {
                let _ = write!(
                    body,
                    "<div><code>{}</code> {}</div>\
                     <div class=\"muted\"><code>{}</code> &middot; <a href=\"/deploys/{}\">deploy #{}</a></div>",
                    escape_html(&cur.version),
                    status_pill(cur.status),
                    escape_html(&short_digest(cur.digest.as_deref())),
                    cur.id,
                    cur.id
                );
            }
            None => {
                body.push_str("<div class=\"muted\">No successful deploy yet.</div>");
            }
        }
        body.push_str("</div>");
    }
    body.push_str("</div>");

    // Recent deploys + filter bar
    body.push_str("<section class=\"card\"><h2>Recent deploys</h2>");
    body.push_str("<form class=\"filter-bar\" method=\"get\" action=\"/\">");
    body.push_str(
        "<select name=\"project\" aria-label=\"Project\"><option value=\"\">All projects</option>",
    );
    for p in projects {
        let sel = if filter_project == Some(p.as_str()) {
            " selected"
        } else {
            ""
        };
        let esc = escape_html(p);
        let _ = write!(body, "<option value=\"{esc}\"{sel}>{esc}</option>");
    }
    body.push_str("</select><select name=\"env\" aria-label=\"Environment\"><option value=\"\">All environments</option>");
    for e in env_names {
        let sel = if filter_env == Some(e.as_str()) {
            " selected"
        } else {
            ""
        };
        let esc = escape_html(e);
        let _ = write!(body, "<option value=\"{esc}\"{sel}>{esc}</option>");
    }
    body.push_str("</select><select name=\"status\" aria-label=\"Status\"><option value=\"\">All statuses</option>");
    for st in [
        Status::Queued,
        Status::Resolving,
        Status::Verifying,
        Status::Deploying,
        Status::Succeeded,
        Status::Failed,
        Status::Canceled,
    ] {
        let sel = if filter_status == Some(st) {
            " selected"
        } else {
            ""
        };
        let s = st.as_str();
        let _ = write!(body, "<option value=\"{s}\"{sel}>{s}</option>");
    }
    body.push_str("</select><button type=\"submit\" class=\"secondary sm\">Filter</button>");
    if filter_project.is_some() || filter_env.is_some() || filter_status.is_some() {
        body.push_str("<a href=\"/\" class=\"muted\">Clear</a>");
    }
    body.push_str("</form>");

    body.push_str(
        "<div class=\"table-wrap\"><table><thead><tr>\
         <th>ID</th><th>Target</th><th>Version</th><th>Digest</th><th>Status</th><th>Actor</th><th>Actions</th>\
         </tr></thead><tbody>",
    );
    if deploys.is_empty() {
        body.push_str(
            "<tr><td colspan=\"7\" class=\"muted\">No deploys match the current filter.</td></tr>",
        );
    } else {
        let csrf_escaped = escape_html(csrf_token);
        for d in deploys {
            let actor = d.subject.as_deref().unwrap_or(&d.issuer);
            let _ = write!(
                body,
                "<tr>\
                 <td><a href=\"/deploys/{}\">#{}</a></td>\
                 <td>{} / {}</td>\
                 <td><code>{}</code></td>\
                 <td><code title=\"{}\">{}</code></td>\
                 <td>{}{}</td>\
                 <td class=\"muted\">{}</td>\
                 <td><div class=\"row-actions\">",
                d.id,
                d.id,
                escape_html(&d.project),
                escape_html(&d.environment),
                escape_html(&d.version),
                escape_html(d.digest.as_deref().unwrap_or("")),
                escape_html(&short_digest(d.digest.as_deref())),
                status_pill(d.status),
                d.error
                    .as_deref()
                    .map(|e| format!("<div class=\"muted\">{}</div>", escape_html(e)))
                    .unwrap_or_default(),
                escape_html(actor),
            );
            if can_operate {
                if d.status == Status::Queued {
                    let _ = write!(
                        body,
                        "<form class=\"inline-form\" method=\"post\" action=\"/deploys/{}/cancel\">\
                         <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                         <button type=\"submit\" class=\"danger sm\">Cancel</button></form>",
                        d.id
                    );
                } else if d.status == Status::Succeeded && d.digest.is_some() {
                    let _ = write!(
                        body,
                        "<form class=\"inline-form\" method=\"post\" action=\"/deploys/{}/rollback\">\
                         <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                         <button type=\"submit\" class=\"secondary sm\">Rollback</button></form>",
                        d.id
                    );
                }
            }
            body.push_str("</div></td></tr>");
        }
    }
    body.push_str("</tbody></table></div></section>");

    // Recent denials
    body.push_str(
        "<section class=\"card\"><h2>Recent policy denials</h2>\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>ID</th><th>Target</th><th>Version</th><th>Actor</th><th>Reason</th>\
         </tr></thead><tbody>",
    );
    if denials.is_empty() {
        body.push_str(
            "<tr><td colspan=\"5\" class=\"muted\">No policy denials recorded.</td></tr>",
        );
    } else {
        for dn in denials {
            let actor = dn.subject.as_deref().unwrap_or(&dn.issuer);
            let _ = write!(
                body,
                "<tr>\
                 <td>#{}</td>\
                 <td>{} / {}</td>\
                 <td><code>{}</code></td>\
                 <td class=\"muted\">{}</td>\
                 <td>{}</td>\
                 </tr>",
                dn.id,
                escape_html(&dn.project),
                escape_html(&dn.environment),
                escape_html(dn.version.as_deref().unwrap_or("—")),
                escape_html(actor),
                escape_html(&dn.reason),
            );
        }
    }
    body.push_str("</tbody></table></div></section></main>");

    layout("Dashboard", &body)
}

pub(crate) fn passkeys_page(
    email: &str,
    role: AdminRole,
    csrf_token: &str,
    passkeys: &[AdminPasskeyRecord],
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let mut body = topbar(email, role, csrf_token);
    let csrf_escaped = escape_html(csrf_token);
    body.push_str("<main class=\"container\">");
    body.push_str(&render_flash(msg, err));

    let _ = write!(
        body,
        "<section class=\"card\">\
           <h1>Your passkeys</h1>\
           <p class=\"muted\">Passkeys let you sign in without waiting for an email code. Email OTP remains available as a recovery method.</p>\
           <label for=\"passkey-name\">New passkey label</label>\
           <input id=\"passkey-name\" type=\"text\" maxlength=\"64\" placeholder=\"e.g. MacBook Touch ID\">\n\
           <input id=\"passkey-csrf\" type=\"hidden\" value=\"{csrf_escaped}\">\n\
           <button type=\"button\" id=\"passkey-register-btn\">Add passkey</button>\n\
           <div id=\"passkey-register-status\" class=\"status-msg muted\"></div>\n\
         </section>"
    );

    body.push_str(
        "<section class=\"card\"><h2>Registered passkeys</h2>\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>Name</th><th>Created (Unix)</th><th>Last used (Unix)</th><th>Actions</th>\
         </tr></thead><tbody>",
    );
    if passkeys.is_empty() {
        body.push_str(
            "<tr><td colspan=\"4\" class=\"muted\">No passkeys registered for your account yet.</td></tr>",
        );
    } else {
        for pk in passkeys {
            let last_used = pk
                .last_used_at
                .map(|t| t.to_string())
                .unwrap_or_else(|| "never".into());
            let _ = write!(
                body,
                "<tr>\
                 <td><strong>{}</strong></td>\
                 <td class=\"muted\">{}</td>\
                 <td class=\"muted\">{}</td>\
                 <td><div class=\"row-actions\">\
                   <form class=\"inline-form\" method=\"post\" action=\"/passkeys/{}/rename\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                     <input type=\"text\" name=\"name\" maxlength=\"64\" required value=\"{}\">\
                     <button type=\"submit\" class=\"secondary sm\">Rename</button>\
                   </form>\
                   <form class=\"inline-form\" method=\"post\" action=\"/passkeys/{}/delete\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                     <button type=\"submit\" class=\"danger sm\">Delete</button>\
                   </form>\
                 </div></td></tr>",
                escape_html(&pk.name),
                pk.created_at,
                escape_html(&last_used),
                pk.id,
                escape_html(&pk.name),
                pk.id,
            );
        }
    }
    body.push_str("</tbody></table></div></section></main>");

    layout("Passkeys", &body)
}

pub(crate) fn users_page(
    email: &str,
    role: AdminRole,
    csrf_token: &str,
    users: &[AdminUser],
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let mut body = topbar(email, role, csrf_token);
    let csrf_escaped = escape_html(csrf_token);
    body.push_str("<main class=\"container\">");
    body.push_str(&render_flash(msg, err));

    let _ = write!(
        body,
        "<section class=\"card\">\
           <h1>Users</h1>\
           <p class=\"muted\"><strong>owner</strong>: full access including users and SMTP settings. \
           <strong>admin</strong>: cancel queued deploys and roll back. \
           <strong>member</strong>: read-only dashboard and own passkeys.</p>\
           <form method=\"post\" action=\"/users/add\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
             <div class=\"form-row\">\
               <div>\
                 <label for=\"user-email\">Email</label>\
                 <input id=\"user-email\" name=\"email\" type=\"email\" required placeholder=\"teammate@example.com\">\
               </div>\
               <div>\
                 <label for=\"user-role\">Role</label>\
                 <select id=\"user-role\" name=\"role\">{role_opts}</select>\
               </div>\
             </div>\
             <button type=\"submit\">Add user</button>\
           </form>\
         </section>",
        role_opts = role_options(AdminRole::Member),
    );

    body.push_str(
        "<section class=\"card\"><h2>Authorized users</h2>\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>Email</th><th>Role</th><th>Added by</th><th>Actions</th>\
         </tr></thead><tbody>",
    );
    for u in users {
        let user_email = escape_html(&u.email);
        let created_by = escape_html(u.created_by.as_deref().unwrap_or("initial setup"));
        let _ = write!(
            body,
            "<tr>\
             <td><strong>{user_email}</strong></td>\
             <td>{}</td>\
             <td class=\"muted\">{created_by}</td>\
             <td><div class=\"row-actions\">\
               <form class=\"inline-form\" method=\"post\" action=\"/users/role\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                 <input type=\"hidden\" name=\"email\" value=\"{user_email}\">\
                 <select name=\"role\">{}</select>\
                 <button type=\"submit\" class=\"secondary sm\">Update role</button>\
               </form>\
               <form class=\"inline-form\" method=\"post\" action=\"/users/delete\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                 <input type=\"hidden\" name=\"email\" value=\"{user_email}\">\
                 <button type=\"submit\" class=\"danger sm\">Remove</button>\
               </form>\
             </div></td></tr>",
            role_pill(u.role),
            role_options(u.role),
        );
    }
    body.push_str("</tbody></table></div></section></main>");

    layout("Users", &body)
}

pub(crate) fn settings_page(
    email: &str,
    role: AdminRole,
    csrf_token: &str,
    smtp: Option<&SmtpSettings>,
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let mut body = topbar(email, role, csrf_token);
    let csrf_escaped = escape_html(csrf_token);
    body.push_str("<main class=\"container\">");
    body.push_str(&render_flash(msg, err));

    let host = smtp.map(|s| s.host.as_str()).unwrap_or("");
    let port = smtp.map(|s| s.port).unwrap_or(587);
    let from = smtp.map(|s| s.from.as_str()).unwrap_or("");
    let username = smtp.and_then(|s| s.username.as_deref()).unwrap_or("");
    let tls = smtp.map(|s| s.tls).unwrap_or(SmtpTls::Starttls);
    let has_password = smtp.and_then(|s| s.password.as_ref()).is_some();
    let password_placeholder = if has_password {
        "Leave blank to keep existing password"
    } else {
        "Optional SMTP password"
    };

    let _ = write!(
        body,
        "<section class=\"card\">\
           <h1>SMTP settings</h1>\
           <p class=\"muted\">Used to deliver one-time sign-in codes. Stored in the local SQLite database.</p>\
           <form method=\"post\" action=\"/settings/smtp\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
             <div class=\"form-row\">\
               <div>\
                 <label for=\"smtp-host\">SMTP host</label>\
                 <input id=\"smtp-host\" name=\"smtp_host\" type=\"text\" required value=\"{host}\">\
               </div>\
               <div>\
                 <label for=\"smtp-port\">SMTP port</label>\
                 <input id=\"smtp-port\" name=\"smtp_port\" type=\"number\" min=\"1\" max=\"65535\" required value=\"{port}\">\
               </div>\
             </div>\
             <div class=\"form-row\">\
               <div>\
                 <label for=\"smtp-tls\">TLS mode</label>\
                 <select id=\"smtp-tls\" name=\"smtp_tls\">{tls_opts}</select>\
               </div>\
               <div>\
                 <label for=\"smtp-from\">From address</label>\
                 <input id=\"smtp-from\" name=\"smtp_from\" type=\"email\" required value=\"{from}\">\
               </div>\
             </div>\
             <div class=\"form-row\">\
               <div>\
                 <label for=\"smtp-username\">SMTP username (optional)</label>\
                 <input id=\"smtp-username\" name=\"smtp_username\" type=\"text\" autocomplete=\"off\" value=\"{username}\">\
               </div>\
               <div>\
                 <label for=\"smtp-password\">SMTP password (optional)</label>\
                 <input id=\"smtp-password\" name=\"smtp_password\" type=\"password\" autocomplete=\"new-password\" placeholder=\"{pw_ph}\">\
               </div>\
             </div>\
             <button type=\"submit\">Save SMTP settings</button>\
           </form>\
         </section></main>",
        host = escape_html(host),
        port = port,
        tls_opts = tls_options(tls),
        from = escape_html(from),
        username = escape_html(username),
        pw_ph = escape_html(password_placeholder),
    );

    layout("Settings", &body)
}

pub(crate) struct DeployDetailView<'a> {
    pub email: &'a str,
    pub role: AdminRole,
    pub csrf_token: &'a str,
    pub deploy: &'a DeployRecord,
    pub history: &'a [DeployRecord],
}

pub(crate) fn deploy_detail_page(view: &DeployDetailView<'_>) -> String {
    let DeployDetailView {
        email,
        role,
        csrf_token,
        deploy,
        history,
    } = *view;
    let can_operate = role >= AdminRole::Admin;
    let csrf_escaped = escape_html(csrf_token);
    let mut body = topbar(email, role, csrf_token);
    body.push_str("<main class=\"container\">");
    body.push_str("<p><a href=\"/\">&larr; Back to dashboard</a></p>");

    let digest_full = deploy.digest.as_deref().unwrap_or("—");
    let actor = deploy.subject.as_deref().unwrap_or("—");
    let finished = deploy
        .finished_at
        .map(|t| t.to_string())
        .unwrap_or_else(|| "—".into());
    let duration = deploy
        .finished_at
        .map(|f| format!("{}s", f.saturating_sub(deploy.requested_at)))
        .unwrap_or_else(|| "in progress".into());

    let _ = write!(
        body,
        "<section class=\"card\">\
           <h1>Deploy #{} &middot; {} / {} {}</h1>\
           <dl class=\"meta-list\">\
             <dt>Version</dt><dd><code>{}</code></dd>\
             <dt>Digest</dt><dd><code>{}</code></dd>\
             <dt>Issuer</dt><dd>{}</dd>\
             <dt>Actor / Subject</dt><dd>{}</dd>\
             <dt>Requested (Unix)</dt><dd>{}</dd>\
             <dt>Finished (Unix)</dt><dd>{}</dd>\
             <dt>Duration</dt><dd>{}</dd>",
        deploy.id,
        escape_html(&deploy.project),
        escape_html(&deploy.environment),
        status_pill(deploy.status),
        escape_html(&deploy.version),
        escape_html(digest_full),
        escape_html(&deploy.issuer),
        escape_html(actor),
        deploy.requested_at,
        escape_html(&finished),
        escape_html(&duration),
    );
    if let Some(err) = deploy.error.as_deref() {
        let _ = write!(
            body,
            "<dt>Error</dt><dd><code>{}</code></dd>",
            escape_html(err)
        );
    }
    body.push_str("</dl>");

    if can_operate {
        if deploy.status == Status::Queued {
            let _ = write!(
                body,
                "<hr class=\"divider\"><form class=\"inline-form\" method=\"post\" action=\"/deploys/{}/cancel\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                 <button type=\"submit\" class=\"danger\">Cancel queued deploy</button></form>",
                deploy.id
            );
        } else if deploy.status == Status::Succeeded && deploy.digest.is_some() {
            let _ = write!(
                body,
                "<hr class=\"divider\"><form class=\"inline-form\" method=\"post\" action=\"/deploys/{}/rollback\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
                 <button type=\"submit\" class=\"secondary\">Roll back to this digest</button></form>",
                deploy.id
            );
        }
    }
    body.push_str("</section>");

    let _ = write!(
        body,
        "<section class=\"card\"><h2>Recent history for {} / {}</h2>\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>ID</th><th>Version</th><th>Digest</th><th>Status</th><th>Requested (Unix)</th>\
         </tr></thead><tbody>",
        escape_html(&deploy.project),
        escape_html(&deploy.environment),
    );
    for h in history {
        let _ = write!(
            body,
            "<tr>\
             <td><a href=\"/deploys/{}\">#{}</a></td>\
             <td><code>{}</code></td>\
             <td><code title=\"{}\">{}</code></td>\
             <td>{}</td>\
             <td class=\"muted\">{}</td>\
             </tr>",
            h.id,
            h.id,
            escape_html(&h.version),
            escape_html(h.digest.as_deref().unwrap_or("")),
            escape_html(&short_digest(h.digest.as_deref())),
            status_pill(h.status),
            h.requested_at,
        );
    }
    body.push_str("</tbody></table></div></section></main>");

    layout(&format!("Deploy #{}", deploy.id), &body)
}
