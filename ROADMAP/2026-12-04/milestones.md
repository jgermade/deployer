# deployer — milestones

## Phase 0 — foundations (done)

- Cargo workspace: `core/policy` (pure, no I/O), `core/oidc`, `core/artifact`,
  `targets/*`, `server` binary.
- Config schema v0 (YAML), loaded and validated at startup; unknown fields rejected.
- CI running the `STACK.md` commands.

## Phase 1 — secure core (done)

- **OIDC**: per-issuer JWKS cache with rotation (refetch on unknown `kid`), check
  `iss`, `aud`, `exp`, `nbf`, max `iat` age; optional `jti` replay cache.
- **Policy**: match claims (`iss`, `aud`, `sub`, `job_workflow_ref`, …) against the
  project/environment rules. Tests for every rejection case: wrong `aud`, wrong repo,
  wrong ref, expired token, unknown project/env.
- **Artifact**: version must match `version_pattern`; resolve tag → digest once; all
  later steps use the digest.
- **cosign**: invoke the `cosign` binary with an argument list
  (`verify --certificate-identity … --certificate-oidc-issuer …` on `image@digest`).
- **Audit**: append-only log (claims subset, project, env, version, digest, result,
  timestamps). Per-(project, env) queue so deploys never overlap.
- **API**: `POST /v1/deploys`, `GET /v1/deploys/{id}`,
  `GET /v1/projects/{project}/environments/{environment}`, `GET /healthz`.
  Reads need a token that policy allows for that project/environment; denials
  answer 404 so existence cannot be probed.
- **Replay**: deploy tokens must carry `jti`; each is accepted once (SQLite).
- Until phase 2, the target step fails with "not implemented" after the
  artifact has been resolved and verified.

## Phase 2 — targets (done)

Target is a trait; each implementation receives only validated, typed input.

- **compose**: `docker compose pull` / `up -d` pinned to digest.
- **ssh**: server-held key; destination restricts it with `command=` in
  `authorized_keys`, so it can only run the deploy script.
- **s3**: download artifact (cosign-verified blob or signed checksum), sync to
  bucket, optional CloudFront invalidation. AWS credentials come from the host
  (instance role), never from CI.
- **script**: escape hatch with fixed argv.
- **s3 artifact format**: ORAS-style OCI artifact, one layer per file named by
  `org.opencontainers.image.title`; packed directories are refused.
- Not done: outbound webhook target (needs a config schema change), k8s/helm
  (later, or via GitOps tag bump).

## Phase 3 — proposed (pending decisions)

### Admin panel

- Login with email + one-time code (OTP sent by email) and passkeys (WebAuthn).
  Likely flow: first login by email OTP, then register a passkey; passkey becomes
  the normal login, email OTP the recovery path.
- Open questions: who is an admin (list in config?), what admins can do (read-only
  history and denials, rollback, cancel queued deploys, manage passkeys), how email
  is sent (SMTP relay), UI technology.
- New dependencies to approve: WebAuthn (e.g. `webauthn-rs`), SMTP (e.g. `lettre`),
  and a config schema change (`admin` section).

### GitHub Deployments integration

- Report status back: deployer creates `deployment_status` entries so GitHub shows
  each deploy and its state per environment (needs a GitHub App).
- Optionally react to `deployment` webhook events (HMAC-verified) as an
  alternative to calling the API from a workflow, with policy rules for that source.
- Optionally act as a custom deployment protection rule (GitHub App gate).
- Open questions: which of the three, and GitHub App vs repository webhook.

### Pre-production hardening

- End-to-end run in a real environment: cosign, ssh, docker compose, S3,
  CloudFront, ghcr.io (see the status section in overview.md).
- First CI run on GitHub (PR from the phase 0–2 branch).
- Private registry authentication (tag resolution, cosign, OCI artifacts).
- API rate limiting (or document it as the reverse proxy's job).

### Other

Rollback from digest history, notifications (Slack/webhook), pull mode, native
Sigstore verification instead of the binary, private registry auth.

## Risks

- JWKS / Sigstore outages block deploys → explicit, logged failure; no fallback
  that skips verification.
- Config schema churn → freeze v0 before targets; changes require approval.
- Dependency footprint (async HTTP, AWS SDK, SSH) → agree the list up front.
- Admin panel adds a new attack surface (sessions, email, WebAuthn) → keep it on
  a separate listener or path, behind the same policy and audit rules.
- GitHub webhook trigger uses a shared secret instead of a per-job OIDC token →
  only adopt it with explicit policy rules for that source.
