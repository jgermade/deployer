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

## Phase 3 — ops & integrations (implemented)

### Admin panel (done)

- Embedded server-rendered UI at `/` with email OTP + WebAuthn passkeys.
- First-boot setup mode (`/setup`) gated by a one-time terminal bootstrap token
  and verified via owner email OTP before persisting SMTP settings and the
  initial `owner` user in SQLite.
- Three-tier RBAC (`owner`, `admin`, `member`) enforced in `core/policy`, with
  `/users`, `/settings`, queued-deploy cancellation, digest-pinned rollback,
  `/deploys/{id}` detail view, and dashboard filtering.

### GitHub Deployments integration (done)

- Status reporting: deployer creates `deployment_status` entries via GitHub App.
- Webhook trigger: `POST /v1/webhooks/github` (HMAC-SHA256 verified, replay-protected,
  and authorized via `core/policy::authorize_github_deployment`).

### Pre-production hardening

- Private registry authentication (`registries:`): done.
- Outbound notifications (signed webhook + Slack): done.
- Outbound webhook deploy target (`type: webhook`): implemented (PR #13).
- Built-in rate limiting for sensitive endpoints: implemented (PR #11).
- Still pending: end-to-end smoke tests in a real environment (cosign, ssh,
  docker compose, S3, CloudFront, ghcr.io, SMTP relay, live GitHub App).

### Later / optional

Config reload without restart (`SIGHUP`), k8s/helm target, pull mode, native
Sigstore verification instead of the `cosign` binary.

## Risks

- JWKS / Sigstore outages block deploys → explicit, logged failure; no fallback
  that skips verification.
- Config schema churn → freeze v0 before targets; changes require approval.
- Dependency footprint (async HTTP, AWS SDK, SSH) → agree the list up front.
- Admin panel adds a new attack surface (sessions, email, WebAuthn) → keep it on
  a separate listener or path, behind the same policy and audit rules.
- GitHub webhook trigger uses a shared secret instead of a per-job OIDC token →
  only adopt it with explicit policy rules for that source.
