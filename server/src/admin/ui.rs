//! Server-rendered HTML views and embedded static assets for the admin panel.
//!
//! No inline scripts or styles are emitted, allowing a strict Content-Security-Policy.
//! Every dynamic string is HTML-escaped before interpolation.

use std::fmt::Write as _;

use deployer_store::{AdminPasskeyRecord, DenialRecord, DeployRecord, Status};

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
label { display: block; font-size: 0.88rem; font-weight: 600; margin-bottom: 0.3rem; }
input[type="email"], input[type="text"] {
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
.inline-form input[type="text"] { width: auto; min-width: 140px; margin: 0; padding: 0.3rem 0.5rem; font-size: 0.85rem; }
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

fn topbar(email: &str, csrf_token: &str) -> String {
    format!(
        "<header class=\"topbar\">\n\
           <a class=\"topbar-brand\" href=\"/\">deployer</a>\n\
           <nav class=\"topbar-nav\">\n\
             <a href=\"/\">Dashboard</a>\n\
             <a href=\"/passkeys\">Passkeys</a>\n\
             <span class=\"topbar-user\">{email}</span>\n\
             <form class=\"inline-form\" method=\"post\" action=\"/auth/logout\">\n\
               <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\n\
               <button type=\"submit\" class=\"secondary sm\">Sign out</button>\n\
             </form>\n\
           </nav>\n\
         </header>\n",
        email = escape_html(email),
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
               <label for=\"login-email\">Admin email</label>\n\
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
               <label for=\"otp-email\">Admin email</label>\n\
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

pub(crate) struct EnvironmentSummary {
    pub project: String,
    pub environment: String,
    pub current: Option<DeployRecord>,
}

pub(crate) struct DashboardView<'a> {
    pub email: &'a str,
    pub csrf_token: &'a str,
    pub environments: &'a [EnvironmentSummary],
    pub deploys: &'a [DeployRecord],
    pub denials: &'a [DenialRecord],
    pub passkey_count: usize,
    pub msg: Option<&'a str>,
    pub err: Option<&'a str>,
}

pub(crate) fn dashboard_page(view: &DashboardView<'_>) -> String {
    let DashboardView {
        email,
        csrf_token,
        environments,
        deploys,
        denials,
        passkey_count,
        msg,
        err,
    } = *view;
    let mut body = topbar(email, csrf_token);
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
                     <div class=\"muted\"><code>{}</code> &middot; deploy #{}</div>",
                    escape_html(&cur.version),
                    status_pill(cur.status),
                    escape_html(&short_digest(cur.digest.as_deref())),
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

    // Recent deploys
    body.push_str(
        "<section class=\"card\"><h2>Recent deploys</h2>\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>ID</th><th>Target</th><th>Version</th><th>Digest</th><th>Status</th><th>Actor</th><th>Actions</th>\
         </tr></thead><tbody>",
    );
    if deploys.is_empty() {
        body.push_str("<tr><td colspan=\"7\" class=\"muted\">No deploys recorded yet.</td></tr>");
    } else {
        let csrf_escaped = escape_html(csrf_token);
        for d in deploys {
            let actor = d.subject.as_deref().unwrap_or(&d.issuer);
            let _ = write!(
                body,
                "<tr>\
                 <td>#{}</td>\
                 <td>{} / {}</td>\
                 <td><code>{}</code></td>\
                 <td><code title=\"{}\">{}</code></td>\
                 <td>{}{}</td>\
                 <td class=\"muted\">{}</td>\
                 <td><div class=\"row-actions\">",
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
    csrf_token: &str,
    passkeys: &[AdminPasskeyRecord],
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let mut body = topbar(email, csrf_token);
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
