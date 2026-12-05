//! Server-rendered HTML views and embedded static assets for the admin panel.
//!
//! Industrial assembly-line & distribution visual system: high-contrast enamel
//! panels, safety-amber/signal-green/fault-red indicators, tabular monospace
//! telemetry, and a live `/styleguide` component catalog.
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
  /* Industrial Drafting / Enamel Steel (Light) */
  --bg: #e8e5dd;
  --surface: #f5f3ed;
  --surface-raised: #fbfaf7;
  --well: #dfdbd1;
  --border: #c5c0b4;
  --border-strong: #1c1f24;
  --ink: #16181c;
  --ink-muted: #555b63;
  --ink-subtle: #6f767f;

  /* Factory Floor Signal Palette */
  --signal: #d4580a;
  --signal-hover: #b54705;
  --signal-ink: #ffffff;
  --ok: #166534;
  --ok-bg: #dcfce7;
  --ok-border: #86efac;
  --fault: #b91c1c;
  --fault-hover: #991b1b;
  --fault-bg: #fee2e2;
  --fault-border: #fca5a5;
  --transit: #9a5b04;
  --transit-bg: #fef3c7;
  --transit-border: #fcd34d;
  --neutral-bg: #e2dfd7;
  --neutral-ink: #3a4048;

  /* Typography & Geometry */
  --font-sans: "Inter", "IBM Plex Sans", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --font-mono: "JetBrains Mono", "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --radius: 2px;
  --shadow-plate: 0 1px 0 rgba(22, 24, 28, 0.08);
  --shadow-well: inset 0 1px 2px rgba(22, 24, 28, 0.08);
}

@media (prefers-color-scheme: dark) {
  :root {
    /* Cast-Iron Control Room (Dark) */
    --bg: #111316;
    --surface: #181b20;
    --surface-raised: #1f2329;
    --well: #0d0f12;
    --border: #2c323b;
    --border-strong: #4b5462;
    --ink: #ebe8e0;
    --ink-muted: #9aa2ad;
    --ink-subtle: #78818d;

    --signal: #ef7622;
    --signal-hover: #f98c3f;
    --signal-ink: #111316;
    --ok: #4ade80;
    --ok-bg: #0f291a;
    --ok-border: #1e5633;
    --fault: #f87171;
    --fault-hover: #ef4444;
    --fault-bg: #2e1214;
    --fault-border: #692226;
    --transit: #fbbf24;
    --transit-bg: #2c2108;
    --transit-border: #61470e;
    --neutral-bg: #252a32;
    --neutral-ink: #b8c0ca;

    --shadow-plate: 0 1px 0 rgba(0, 0, 0, 0.45);
    --shadow-well: inset 0 1px 3px rgba(0, 0, 0, 0.45);
  }
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--ink);
  line-height: 1.48;
  font-size: 14px;
  -webkit-font-smoothing: antialiased;
}

a { color: var(--signal); text-decoration: none; font-weight: 500; }
a:hover { text-decoration: underline; }

code, .mono {
  font-family: var(--font-mono);
  font-size: 0.86em;
  font-variant-numeric: tabular-nums;
}

.tabular { font-variant-numeric: tabular-nums; }

/* Hazard accent strip (used sparingly on setup & fault banners) */
.hazard-bar {
  height: 5px;
  width: 100%;
  background: repeating-linear-gradient(
    -45deg,
    var(--signal),
    var(--signal) 8px,
    var(--border-strong) 8px,
    var(--border-strong) 16px
  );
}

/* Top Control Bar */
.topbar {
  background: var(--surface);
  border-bottom: 2px solid var(--border-strong);
  padding: 0.7rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}

.topbar-brand {
  display: inline-flex;
  align-items: center;
  gap: 0.55rem;
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 0.98rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink);
}
.topbar-brand:hover { text-decoration: none; color: var(--signal); }

.brand-mark {
  display: inline-block;
  width: 10px;
  height: 10px;
  background: var(--signal);
  border: 1px solid var(--border-strong);
  border-radius: 1px;
}

.topbar-nav {
  display: flex;
  align-items: center;
  gap: 1.15rem;
  flex-wrap: wrap;
}

.topbar-nav a {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--ink-muted);
  padding: 0.25rem 0;
  border-bottom: 2px solid transparent;
}
.topbar-nav a:hover {
  color: var(--ink);
  border-bottom-color: var(--signal);
  text-decoration: none;
}

.topbar-user {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  color: var(--ink-muted);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  padding-left: 0.75rem;
  border-left: 1px solid var(--border);
}

/* Layout Containers */
.container { max-width: 1180px; margin: 1.5rem auto 2.5rem; padding: 0 1.25rem; }
.login-wrap { max-width: 460px; margin: 3rem auto; padding: 0 1rem; }
.setup-wrap { max-width: 600px; margin: 2.25rem auto; padding: 0 1rem; }

.page-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
  margin-bottom: 1rem;
  padding-bottom: 0.65rem;
  border-bottom: 1px solid var(--border);
}

.kicker {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.12em;
  color: var(--ink-subtle);
  margin-bottom: 0.2rem;
}

h1 {
  font-size: 1.35rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  margin: 0;
}

h2 {
  font-family: var(--font-mono);
  font-size: 0.84rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.09em;
  color: var(--ink);
  margin: 0 0 0.85rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}

h3 {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--ink-muted);
  margin: 1rem 0 0.5rem;
}

.muted { color: var(--ink-muted); font-size: 0.88rem; }

/* Industrial Plates / Cards */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 2px solid var(--border-strong);
  border-radius: var(--radius);
  padding: 1.25rem;
  margin-bottom: 1.25rem;
  box-shadow: var(--shadow-plate);
}

.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  flex-wrap: wrap;
  margin-bottom: 0.9rem;
  padding-bottom: 0.6rem;
  border-bottom: 1px solid var(--border);
}
.card-header h2, .card-header h1 { margin: 0; }

/* Flash Alerts */
.flash {
  padding: 0.7rem 0.95rem;
  border-radius: var(--radius);
  margin-bottom: 1rem;
  border: 1px solid var(--border);
  border-left: 4px solid var(--border-strong);
  background: var(--surface-raised);
  color: var(--ink);
  font-size: 0.9rem;
}
.flash.ok {
  background: var(--ok-bg);
  color: var(--ok);
  border-color: var(--ok-border);
  border-left-color: var(--ok);
}
.flash.err {
  background: var(--fault-bg);
  color: var(--fault);
  border-color: var(--fault-border);
  border-left-color: var(--fault);
}
.flash.warn {
  background: var(--transit-bg);
  color: var(--transit);
  border-color: var(--transit-border);
  border-left-color: var(--transit);
}

/* Dispatch Bay Grid */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 0.9rem;
  margin-bottom: 1.25rem;
}

.env-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 2px solid var(--border-strong);
  border-radius: var(--radius);
  padding: 0.95rem 1.05rem;
  box-shadow: var(--shadow-plate);
  display: flex;
  flex-direction: column;
  gap: 0.45rem;
}

.env-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
}

.env-title {
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 0.86rem;
  letter-spacing: 0.03em;
}

.env-version {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 1rem;
  font-weight: 700;
}

/* Indicator LEDs */
.led {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--ink-subtle);
  flex-shrink: 0;
}
.led-ok { background: var(--ok); }
.led-fault { background: var(--fault); }
.led-transit { background: var(--signal); }

/* Status & Role Stamped Pills */
.pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.14rem 0.48rem;
  border-radius: var(--radius);
  font-family: var(--font-mono);
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  border: 1px solid transparent;
  line-height: 1.3;
}
.pill-succeeded { background: var(--ok-bg); color: var(--ok); border-color: var(--ok-border); }
.pill-failed { background: var(--fault-bg); color: var(--fault); border-color: var(--fault-border); }
.pill-canceled { background: var(--neutral-bg); color: var(--neutral-ink); border-color: var(--border); }
.pill-active { background: var(--transit-bg); color: var(--transit); border-color: var(--transit-border); }
.pill-owner { background: var(--ok-bg); color: var(--ok); border-color: var(--ok-border); }
.pill-admin { background: var(--transit-bg); color: var(--transit); border-color: var(--transit-border); }
.pill-member { background: var(--neutral-bg); color: var(--neutral-ink); border-color: var(--border); }

/* Assembly-Line Pipeline Tracker */
.pipeline {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 0.4rem;
  margin: 0.85rem 0 1rem;
}
@media (max-width: 700px) {
  .pipeline { grid-template-columns: 1fr; }
}
.stage {
  background: var(--surface-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 0.5rem 0.65rem;
  font-family: var(--font-mono);
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--ink-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.35rem;
}
.stage-num { opacity: 0.65; }
.stage-done {
  background: var(--ok-bg);
  border-color: var(--ok-border);
  color: var(--ok);
  font-weight: 700;
}
.stage-active {
  background: var(--transit-bg);
  border-color: var(--transit-border);
  color: var(--transit);
  font-weight: 700;
}
.stage-fault {
  background: var(--fault-bg);
  border-color: var(--fault-border);
  color: var(--fault);
  font-weight: 700;
}
.stage-halted {
  background: var(--neutral-bg);
  border-color: var(--border);
  color: var(--neutral-ink);
  font-weight: 700;
}

/* Tables */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td {
  text-align: left;
  padding: 0.55rem 0.65rem;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
th {
  font-family: var(--font-mono);
  color: var(--ink-muted);
  font-weight: 700;
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  background: var(--surface-raised);
  border-bottom: 1px solid var(--border-strong);
}
tbody tr:hover { background: var(--surface-raised); }

/* Forms & Inputs */
.form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 0.85rem; }
@media (max-width: 560px) {
  .form-row { grid-template-columns: 1fr; }
}

label {
  display: block;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--ink-muted);
  margin-bottom: 0.3rem;
}

input[type="email"],
input[type="text"],
input[type="password"],
input[type="number"],
select {
  width: 100%;
  padding: 0.52rem 0.65rem;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface-raised);
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 0.88rem;
  margin-bottom: 0.8rem;
  box-shadow: var(--shadow-well);
}

input:focus, select:focus {
  outline: 2px solid var(--signal);
  outline-offset: -1px;
  border-color: var(--signal);
}

/* Mechanical Buttons */
button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.4rem;
  padding: 0.5rem 0.95rem;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius);
  background: var(--signal);
  color: var(--signal-ink);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  cursor: pointer;
  transition: background 120ms ease, transform 60ms ease;
}
button:hover, .btn:hover { background: var(--signal-hover); text-decoration: none; }
button:active, .btn:active { transform: translateY(1px); }
button:disabled { opacity: 0.48; cursor: not-allowed; transform: none; }

button.secondary, .btn.secondary {
  background: var(--surface-raised);
  color: var(--ink);
  border-color: var(--border);
}
button.secondary:hover, .btn.secondary:hover {
  background: var(--well);
  border-color: var(--border-strong);
}

button.danger, .btn.danger {
  background: var(--fault);
  color: #ffffff;
  border-color: var(--fault-hover);
}
button.danger:hover, .btn.danger:hover { background: var(--fault-hover); }

button.sm, .btn.sm { padding: 0.3rem 0.6rem; font-size: 0.72rem; }

.inline-form { display: inline-flex; align-items: center; gap: 0.4rem; margin: 0; }
.inline-form input[type="text"],
.inline-form select {
  width: auto;
  min-width: 120px;
  margin: 0;
  padding: 0.3rem 0.5rem;
  font-size: 0.8rem;
}

.row-actions { display: flex; gap: 0.4rem; flex-wrap: wrap; align-items: center; }
.divider { border: 0; border-top: 1px solid var(--border); margin: 1.15rem 0; }
.status-msg { margin-top: 0.55rem; font-family: var(--font-mono); font-size: 0.82rem; min-height: 1.2em; }
.status-msg.err { color: var(--fault); }

/* Filter Bar */
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.9rem;
  padding: 0.55rem 0.7rem;
  background: var(--surface-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.filter-bar select {
  width: auto;
  min-width: 140px;
  margin: 0;
  padding: 0.32rem 0.55rem;
  font-size: 0.8rem;
}

/* Spec Sheet Metadata List */
.meta-list {
  display: grid;
  grid-template-columns: 180px 1fr;
  gap: 0.5rem 1rem;
  margin: 0;
}
@media (max-width: 560px) {
  .meta-list { grid-template-columns: 1fr; gap: 0.25rem; }
}
.meta-list dt {
  font-family: var(--font-mono);
  color: var(--ink-muted);
  font-weight: 700;
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.07em;
}
.meta-list dd { margin: 0; word-break: break-word; font-variant-numeric: tabular-nums; }

/* Styleguide Swatches */
.swatch-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(170px, 1fr));
  gap: 0.75rem;
}
.swatch {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  background: var(--surface-raised);
}
.swatch-chip { height: 42px; border-bottom: 1px solid var(--border); }
.swatch-bg { background: var(--bg); }
.swatch-surface { background: var(--surface); }
.swatch-ink { background: var(--ink); }
.swatch-signal { background: var(--signal); }
.swatch-ok { background: var(--ok); }
.swatch-transit { background: var(--transit); }
.swatch-fault { background: var(--fault); }
.swatch-meta { padding: 0.45rem 0.55rem; font-family: var(--font-mono); font-size: 0.74rem; }
.swatch-name { font-weight: 700; display: block; }
.swatch-var { color: var(--ink-muted); }

/* Footer */
.site-footer {
  max-width: 1180px;
  margin: 0 auto 2rem;
  padding: 0.8rem 1.25rem 0;
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  color: var(--ink-subtle);
  text-transform: uppercase;
  letter-spacing: 0.07em;
}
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
        setStatus(statusEl, "Enter your email address first.", true);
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
        Status::Succeeded => {
            "<span class=\"pill pill-succeeded\"><span class=\"led led-ok\"></span>succeeded</span>"
        }
        Status::Failed => {
            "<span class=\"pill pill-failed\"><span class=\"led led-fault\"></span>failed</span>"
        }
        Status::Canceled => "<span class=\"pill pill-canceled\">canceled</span>",
        Status::Queued => {
            "<span class=\"pill pill-active\"><span class=\"led led-transit\"></span>queued</span>"
        }
        Status::Resolving => {
            "<span class=\"pill pill-active\"><span class=\"led led-transit\"></span>resolving</span>"
        }
        Status::Verifying => {
            "<span class=\"pill pill-active\"><span class=\"led led-transit\"></span>verifying</span>"
        }
        Status::Deploying => {
            "<span class=\"pill pill-active\"><span class=\"led led-transit\"></span>deploying</span>"
        }
    }
}

fn role_pill(role: AdminRole) -> &'static str {
    match role {
        AdminRole::Owner => "<span class=\"pill pill-owner\">owner</span>",
        AdminRole::Admin => "<span class=\"pill pill-admin\">admin</span>",
        AdminRole::Member => "<span class=\"pill pill-member\">member</span>",
    }
}

fn render_pipeline(status: Status) -> String {
    let stages = [
        ("01", "Queued"),
        ("02", "Resolving"),
        ("03", "Verifying"),
        ("04", "Deploying"),
        ("05", "Delivered"),
    ];
    let mut out = String::from("<div class=\"pipeline\" aria-label=\"Deploy pipeline\">");
    for (idx, (num, label)) in stages.iter().enumerate() {
        let cls = match status {
            Status::Succeeded => "stage stage-done",
            Status::Queued => match idx {
                0 => "stage stage-active",
                _ => "stage",
            },
            Status::Resolving => match idx {
                0 => "stage stage-done",
                1 => "stage stage-active",
                _ => "stage",
            },
            Status::Verifying => match idx {
                0 | 1 => "stage stage-done",
                2 => "stage stage-active",
                _ => "stage",
            },
            Status::Deploying => match idx {
                0..=2 => "stage stage-done",
                3 => "stage stage-active",
                _ => "stage",
            },
            Status::Failed => match idx {
                0 => "stage stage-done",
                4 => "stage stage-fault",
                _ => "stage stage-halted",
            },
            Status::Canceled => match idx {
                0 => "stage stage-halted",
                _ => "stage",
            },
        };
        let _ = write!(
            out,
            "<div class=\"{cls}\"><span>{label}</span><span class=\"stage-num\">{num}</span></div>"
        );
    }
    out.push_str("</div>");
    out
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
           <a class=\"topbar-brand\" href=\"/\"><span class=\"brand-mark\"></span>deployer // control</a>\n\
           <nav class=\"topbar-nav\">\n\
             <a href=\"/\">Dispatch</a>\n\
             <a href=\"/passkeys\">Passkeys</a>\n\
             {owner_links}\
             <a href=\"/styleguide\">Styleguide</a>\n\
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

fn footer() -> &'static str {
    "<footer class=\"site-footer\">\
       <span>deployer // digest-pinned distribution line</span>\
       <span><a href=\"/styleguide\">UI Styleguide</a> &middot; <a href=\"/healthz\">Health</a> &middot; <a href=\"/metrics\">Metrics</a></span>\
     </footer>"
}

pub(crate) fn login_page(
    email_prefill: Option<&str>,
    msg: Option<&str>,
    err: Option<&str>,
) -> String {
    let prefill = email_prefill.map(str::trim).filter(|s| !s.is_empty());
    let flash = render_flash(msg, err);
    let content = match prefill {
        Some(email_raw) => {
            let email = escape_html(email_raw);
            format!(
                "<div class=\"kicker\">Operator Access // Gate 02</div>\n\
                 <h1>Verify sign-in code</h1>\n\
                 <p class=\"muted\">Enter the 6-digit code sent to <strong>{email}</strong>.</p>\n\
                 {flash}\n\
                 <form method=\"post\" action=\"/auth/otp/verify\">\n\
                   <input type=\"hidden\" name=\"email\" value=\"{email}\">\n\
                   <label for=\"otp-code\">6-digit code</label>\n\
                   <input id=\"otp-code\" name=\"code\" type=\"text\" required autofocus inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"123456\">\n\
                   <div class=\"row-actions\">\n\
                     <button type=\"submit\">Verify code</button>\n\
                     <a href=\"/login\" class=\"btn secondary\">Use different email</a>\n\
                   </div>\n\
                 </form>\n\
                 <hr class=\"divider\">\n\
                 <form method=\"post\" action=\"/auth/otp/request\">\n\
                   <input type=\"hidden\" name=\"email\" value=\"{email}\">\n\
                   <button type=\"submit\" class=\"secondary sm\">Resend code</button>\n\
                 </form>"
            )
        }
        None => format!(
            "<div class=\"kicker\">Operator Access // Gate 01</div>\n\
             <h1>deployer control</h1>\n\
             <p class=\"muted\">Authenticate with a hardware passkey or request a 6-digit one-time dispatch code by email.</p>\n\
             {flash}\n\
             <form method=\"post\" action=\"/auth/otp/request\">\n\
               <label for=\"login-email\">Operator email</label>\n\
               <input id=\"login-email\" name=\"email\" type=\"email\" required autofocus autocomplete=\"username webauthn\" placeholder=\"ops@example.com\">\n\
               <div class=\"row-actions\">\n\
                 <button type=\"button\" id=\"passkey-login-btn\">Sign in with passkey</button>\n\
                 <button type=\"submit\" class=\"secondary\">Send email code</button>\n\
               </div>\n\
               <div id=\"passkey-login-status\" class=\"status-msg muted\"></div>\n\
             </form>"
        ),
    };
    let body = format!(
        "<div class=\"hazard-bar\"></div>\n\
         <main class=\"login-wrap\">\n\
           <div class=\"card\">\n\
             {content}\n\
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
               <div class=\"kicker\">Commissioning // Step 02</div>\n\
               <h2>Verify owner email &amp; SMTP relay</h2>\n\
               <p class=\"muted\">Enter the 6-digit code dispatched to <strong>{email}</strong> to confirm SMTP delivery and activate the primary owner account.</p>\n\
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
        "<div class=\"hazard-bar\"></div>\n\
         <main class=\"setup-wrap\">\n\
           {flash}\n\
           {verify_card}\n\
           <div class=\"card\">\n\
             <div class=\"kicker\">Commissioning // Station 00</div>\n\
             <h1>Initial setup</h1>\n\
             <p class=\"muted\">No owner account is registered in SQLite. Paste the one-time setup token from the server terminal, specify the owner email, and configure the outbound SMTP relay. A 6-digit verification code will be sent before commissioning completes.</p>\n\
             <form method=\"post\" action=\"/setup/start\">\n\
               <label for=\"setup-token\">Setup token (from terminal)</label>\n\
               <input id=\"setup-token\" name=\"setup_token\" type=\"text\" required autocomplete=\"off\" placeholder=\"Paste token from server logs\">\n\
               <label for=\"owner-email\">Owner email</label>\n\
               <input id=\"owner-email\" name=\"owner_email\" type=\"email\" required value=\"{owner_email}\" placeholder=\"owner@example.com\">\n\
               <hr class=\"divider\">\n\
               <h2>SMTP relay specification</h2>\n\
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
            "<div class=\"flash warn\">No hardware passkey registered yet. \
             <a href=\"/passkeys\">Register a passkey</a> for fast sign-in; email OTP remains active as recovery.</div>",
        );
    }

    body.push_str(
        "<div class=\"page-header\">\
           <div><div class=\"kicker\">Distribution Floor // Active Bays</div><h1>Environments</h1></div>\
         </div>\
         <div class=\"grid\">",
    );
    for (idx, env) in environments.iter().enumerate() {
        let led = match &env.current {
            Some(_) => "<span class=\"led led-ok\"></span>",
            None => "<span class=\"led\"></span>",
        };
        let _ = write!(
            body,
            "<div class=\"env-card\">\
               <div class=\"env-head\">\
                 <span class=\"kicker\">BAY {:02}</span>{led}\
               </div>\
               <div class=\"env-title\">{} / {}</div>",
            idx + 1,
            escape_html(&env.project),
            escape_html(&env.environment)
        );
        match &env.current {
            Some(cur) => {
                let _ = write!(
                    body,
                    "<div class=\"env-version\"><code>{}</code> {}</div>\
                     <div class=\"muted mono\">{} &middot; <a href=\"/deploys/{}\">deploy #{}</a></div>",
                    escape_html(&cur.version),
                    status_pill(cur.status),
                    escape_html(&short_digest(cur.digest.as_deref())),
                    cur.id,
                    cur.id
                );
            }
            None => {
                body.push_str("<div class=\"muted\">Standby — no verified deploy yet.</div>");
            }
        }
        body.push_str("</div>");
    }
    body.push_str("</div>");

    // Recent deploys + filter bar
    body.push_str(
        "<section class=\"card\">\
           <div class=\"card-header\"><h2>Dispatch manifest // Recent deploys</h2></div>",
    );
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
        body.push_str("<a href=\"/\" class=\"muted mono\">Clear</a>");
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
                 <td class=\"mono\"><a href=\"/deploys/{}\">#{}</a></td>\
                 <td class=\"mono\">{} / {}</td>\
                 <td><code>{}</code></td>\
                 <td><code title=\"{}\">{}</code></td>\
                 <td>{}{}</td>\
                 <td class=\"muted mono\">{}</td>\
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
        "<section class=\"card\">\
           <div class=\"card-header\"><h2>Security gate // Recent policy denials</h2></div>\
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
                 <td class=\"mono\">#{}</td>\
                 <td class=\"mono\">{} / {}</td>\
                 <td><code>{}</code></td>\
                 <td class=\"muted mono\">{}</td>\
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
    body.push_str(footer());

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
        "<div class=\"page-header\">\
           <div><div class=\"kicker\">Operator Credentials // WebAuthn</div><h1>Your passkeys</h1></div>\
         </div>\
         <section class=\"card\">\
           <h2>Register hardware authenticator</h2>\
           <p class=\"muted\">Passkeys provide phishing-resistant sign-in without waiting for an email OTP. Email OTP stays enabled for recovery.</p>\
           <label for=\"passkey-name\">Passkey label</label>\
           <input id=\"passkey-name\" type=\"text\" maxlength=\"64\" placeholder=\"e.g. MacBook Touch ID / YubiKey 5\">\n\
           <input id=\"passkey-csrf\" type=\"hidden\" value=\"{csrf_escaped}\">\n\
           <button type=\"button\" id=\"passkey-register-btn\">Add passkey</button>\n\
           <div id=\"passkey-register-status\" class=\"status-msg muted\"></div>\n\
         </section>"
    );

    body.push_str(
        "<section class=\"card\">\
           <div class=\"card-header\"><h2>Registered passkeys</h2></div>\
           <div class=\"table-wrap\"><table><thead><tr>\
             <th>Label</th><th>Created (Unix)</th><th>Last used (Unix)</th><th>Actions</th>\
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
                 <td class=\"muted mono\">{}</td>\
                 <td class=\"muted mono\">{}</td>\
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
    body.push_str(footer());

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
        "<div class=\"page-header\">\
           <div><div class=\"kicker\">Access Control // RBAC Roster</div><h1>Users</h1></div>\
         </div>\
         <section class=\"card\">\
           <h2>Provision operator</h2>\
           <p class=\"muted\"><strong>owner</strong>: full control including users &amp; SMTP. \
           <strong>admin</strong>: cancel queued deploys &amp; digest rollback. \
           <strong>member</strong>: read-only dispatch view &amp; own passkeys.</p>\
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
        "<section class=\"card\">\
           <div class=\"card-header\"><h2>Authorized roster</h2></div>\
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
             <td class=\"mono\"><strong>{user_email}</strong></td>\
             <td>{}</td>\
             <td class=\"muted mono\">{created_by}</td>\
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
    body.push_str(footer());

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
        "<div class=\"page-header\">\
           <div><div class=\"kicker\">System Configuration // Outbound Mail</div><h1>SMTP settings</h1></div>\
         </div>\
         <section class=\"card\">\
           <h2>SMTP relay specification</h2>\
           <p class=\"muted\">Used to dispatch one-time sign-in codes. Persisted locally in SQLite (0600).</p>\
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
    body.push_str(footer());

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
    body.push_str("<p class=\"mono\"><a href=\"/\">&larr; Back to dispatch</a></p>");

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
           <div class=\"card-header\">\
             <div>\
               <div class=\"kicker\">Dispatch Manifest // Record #{}</div>\
               <h1>Deploy #{} &middot; {} / {}</h1>\
             </div>\
             {}\
           </div>\
           {}\
           <dl class=\"meta-list\">\
             <dt>Version</dt><dd><code>{}</code></dd>\
             <dt>Digest</dt><dd><code>{}</code></dd>\
             <dt>Issuer</dt><dd class=\"mono\">{}</dd>\
             <dt>Actor / Subject</dt><dd class=\"mono\">{}</dd>\
             <dt>Requested (Unix)</dt><dd class=\"mono\">{}</dd>\
             <dt>Finished (Unix)</dt><dd class=\"mono\">{}</dd>\
             <dt>Duration</dt><dd class=\"mono\">{}</dd>",
        deploy.id,
        deploy.id,
        escape_html(&deploy.project),
        escape_html(&deploy.environment),
        status_pill(deploy.status),
        render_pipeline(deploy.status),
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
            "<dt>Fault detail</dt><dd><div class=\"flash err\"><code>{}</code></div></dd>",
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
        "<section class=\"card\">\
           <div class=\"card-header\"><h2>Bay history // {} / {}</h2></div>\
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
             <td class=\"mono\"><a href=\"/deploys/{}\">#{}</a></td>\
             <td><code>{}</code></td>\
             <td><code title=\"{}\">{}</code></td>\
             <td>{}</td>\
             <td class=\"muted mono\">{}</td>\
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
    body.push_str(footer());

    layout(&format!("Deploy #{}", deploy.id), &body)
}

pub(crate) fn styleguide_page(email: &str, role: AdminRole, csrf_token: &str) -> String {
    let mut body = topbar(email, role, csrf_token);
    let _ = write!(
        body,
        "<main class=\"container\">\
           <div class=\"page-header\">\
             <div>\
               <div class=\"kicker\">Design System // Spec Rev 01</div>\
               <h1>Industrial UI Styleguide</h1>\
             </div>\
             <span class=\"pill pill-active\">Assembly &amp; Distribution</span>\
           </div>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>01 // Color tokens &amp; signal palette</h2></div>\
             <div class=\"swatch-grid\">\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-bg\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Canvas</span><span class=\"swatch-var\">--bg</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-surface\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Enamel Plate</span><span class=\"swatch-var\">--surface</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-ink\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Gunmetal Ink</span><span class=\"swatch-var\">--ink</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-signal\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Safety Amber</span><span class=\"swatch-var\">--signal</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-ok\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Signal Green</span><span class=\"swatch-var\">--ok</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-transit\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Transit Yellow</span><span class=\"swatch-var\">--transit</span></div></div>\
               <div class=\"swatch\"><div class=\"swatch-chip swatch-fault\"></div><div class=\"swatch-meta\"><span class=\"swatch-name\">Fault Red</span><span class=\"swatch-var\">--fault</span></div></div>\
             </div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>02 // Typography &amp; hazard strip</h2></div>\
             <div class=\"hazard-bar\"></div>\
             <h3>Stamped micro-labels &amp; hierarchy</h3>\
             <div class=\"kicker\">Kicker // Station 01</div>\
             <h1>Page heading — Dispatch Control</h1>\
             <p class=\"muted\">Body copy uses clean industrial grotesque. Digests, IDs, ports, and timestamps use tabular monospace: <code>sha256:4b825dc642cb…</code> &middot; <code>#0042</code> &middot; <code>127.0.0.1:8787</code>.</p>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>03 // Buttons &amp; tactile controls</h2></div>\
             <div class=\"row-actions\">\
               <button type=\"button\">Primary action</button>\
               <button type=\"button\" class=\"secondary\">Secondary</button>\
               <button type=\"button\" class=\"danger\">Halt / Delete</button>\
               <button type=\"button\" class=\"sm\">Small primary</button>\
               <button type=\"button\" class=\"secondary sm\">Small secondary</button>\
               <button type=\"button\" class=\"danger sm\">Small danger</button>\
               <button type=\"button\" disabled>Disabled</button>\
             </div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>04 // Status pills, LEDs &amp; role badges</h2></div>\
             <h3>Deploy lifecycle statuses</h3>\
             <div class=\"row-actions\">\
               {} {} {} {} {} {} {}\
             </div>\
             <h3>RBAC operator roles</h3>\
             <div class=\"row-actions\">\
               {} {} {}\
             </div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>05 // Assembly-line pipeline tracker</h2></div>\
             <h3>Delivered (succeeded)</h3>\
             {}\
             <h3>In transit (verifying)</h3>\
             {}\
             <h3>Faulted (failed)</h3>\
             {}\
             <h3>Halted (canceled)</h3>\
             {}\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>06 // Flash notices &amp; alerts</h2></div>\
             <div class=\"flash ok\">Delivered — deploy #42 verified by cosign and rolled out to production.</div>\
             <div class=\"flash warn\">Attention — no hardware passkey registered yet; email OTP remains active.</div>\
             <div class=\"flash err\">Fault — cosign verify failed: certificate identity mismatch.</div>\
             <div class=\"flash\">System notice — SIGHUP received; configuration reloaded without restart.</div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>07 // Dispatch bay cards</h2></div>\
             <div class=\"grid\">\
               <div class=\"env-card\">\
                 <div class=\"env-head\"><span class=\"kicker\">BAY 01</span><span class=\"led led-ok\"></span></div>\
                 <div class=\"env-title\">demo-app / production</div>\
                 <div class=\"env-version\"><code>v1.4.2</code> {}</div>\
                 <div class=\"muted mono\">sha256:4b825dc642cb… &middot; <a href=\"#\">deploy #42</a></div>\
               </div>\
               <div class=\"env-card\">\
                 <div class=\"env-head\"><span class=\"kicker\">BAY 02</span><span class=\"led\"></span></div>\
                 <div class=\"env-title\">demo-app / staging</div>\
                 <div class=\"muted\">Standby — no verified deploy yet.</div>\
               </div>\
             </div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>08 // Forms, inputs &amp; filter bar</h2></div>\
             <div class=\"filter-bar\">\
               <select aria-label=\"Demo project\"><option>All projects</option><option>demo-app</option></select>\
               <select aria-label=\"Demo env\"><option>All environments</option><option>production</option></select>\
               <select aria-label=\"Demo status\"><option>All statuses</option><option>succeeded</option></select>\
               <button type=\"button\" class=\"secondary sm\">Filter</button>\
             </div>\
             <div class=\"form-row\">\
               <div><label for=\"sg-email\">Operator email</label><input id=\"sg-email\" type=\"email\" value=\"ops@example.com\"></div>\
               <div><label for=\"sg-port\">SMTP port</label><input id=\"sg-port\" type=\"number\" value=\"587\"></div>\
             </div>\
             <div class=\"form-row\">\
               <div><label for=\"sg-role\">Role</label><select id=\"sg-role\">{}</select></div>\
               <div><label for=\"sg-pass\">Secret / password</label><input id=\"sg-pass\" type=\"password\" placeholder=\"••••••••\"></div>\
             </div>\
           </section>\
           <section class=\"card\">\
             <div class=\"card-header\"><h2>09 // Manifest table &amp; spec list</h2></div>\
             <div class=\"table-wrap\"><table><thead><tr>\
               <th>ID</th><th>Target</th><th>Version</th><th>Digest</th><th>Status</th><th>Actions</th>\
             </tr></thead><tbody>\
               <tr>\
                 <td class=\"mono\"><a href=\"#\">#42</a></td>\
                 <td class=\"mono\">demo-app / production</td>\
                 <td><code>v1.4.2</code></td>\
                 <td><code>sha256:4b825dc642cb…</code></td>\
                 <td>{}</td>\
                 <td><button type=\"button\" class=\"secondary sm\">Rollback</button></td>\
               </tr>\
               <tr>\
                 <td class=\"mono\"><a href=\"#\">#43</a></td>\
                 <td class=\"mono\">demo-app / staging</td>\
                 <td><code>v1.5.0</code></td>\
                 <td><code>—</code></td>\
                 <td>{}</td>\
                 <td><button type=\"button\" class=\"danger sm\">Cancel</button></td>\
               </tr>\
             </tbody></table></div>\
             <hr class=\"divider\">\
             <dl class=\"meta-list\">\
               <dt>Digest</dt><dd><code>sha256:4b825dc642cb6eb9a060e54bf8d69288fbee4904a1b2c3d4e5f60718293a4b5c</code></dd>\
               <dt>Issuer</dt><dd class=\"mono\">https://token.actions.githubusercontent.com</dd>\
               <dt>Duration</dt><dd class=\"mono\">18s</dd>\
             </dl>\
           </section>\
         </main>",
        status_pill(Status::Queued),
        status_pill(Status::Resolving),
        status_pill(Status::Verifying),
        status_pill(Status::Deploying),
        status_pill(Status::Succeeded),
        status_pill(Status::Failed),
        status_pill(Status::Canceled),
        role_pill(AdminRole::Owner),
        role_pill(AdminRole::Admin),
        role_pill(AdminRole::Member),
        render_pipeline(Status::Succeeded),
        render_pipeline(Status::Verifying),
        render_pipeline(Status::Failed),
        render_pipeline(Status::Canceled),
        status_pill(Status::Succeeded),
        role_options(AdminRole::Admin),
        status_pill(Status::Succeeded),
        status_pill(Status::Queued),
    );
    body.push_str(footer());
    layout("Styleguide", &body)
}
