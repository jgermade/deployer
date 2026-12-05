# deployer — overview

A small, self-hosted deploy server. It accepts deploy requests authenticated with
OIDC tokens (GitHub Actions first, other issuers later), verifies the artifact with
cosign, and runs a deploy plan declared in **its own configuration**. A request only
says *what* (project, environment, version); *how* lives on the server, never in the
payload.

## Request flow

```
CI (OIDC JWT + {project, env, version}) ──► deployer
   1. validate JWT (signature via cached JWKS, iss, aud, exp/iat, optional jti replay check)
   2. core/policy: may this identity deploy this project to this environment?
   3. validate version against the project's pattern, resolve tag → digest once
   4. verify the cosign signature of that digest (signer identity + issuer)
   5. run the target (S3 / SSH / compose / k8s / script) with the digest
   6. write an audit entry and return status
```

## Goals

- Authorization by declarative policy, not just authentication (`core/policy` is
  the only module that decides).
- Deploy by digest, never by mutable tag.
- No shell anywhere: processes are spawned with argument lists; every external
  input (claims, versions, paths) is validated before use.
- One serialized queue per (project, environment).
- Audit log of who / what / when / result, which doubles as "what runs where".
- Multiple OIDC issuers, each with its own rules.
- Single static binary + one config file.

## Non-goals (for now)

Own approval flow, pull/polling mode. Admin panel, GitHub Deployments
integration, rollback and notifications are proposed for phase 3 in
[milestones.md](milestones.md).

## Configuration

YAML, schema v0. The reference example is [`examples/deployer.yaml`](../../examples/deployer.yaml);
the schema lives in `core/config`. Highlights:

- Top-level `issuers` names the trusted OIDC issuers; allow rules reference them by name.
- `allow` is a list of rules; each matches `issuer`, `audience` and an exact `claims`
  map that must include `sub`.
- Targets are tagged by `type`: `ssh`, `compose`, `s3`, `script`.
- Unknown fields are rejected; every validation error is reported at once.

Audit log and deploy history: SQLite.

## Status (2026-12-04)

- Phases 0–2 merged on `main` (PR #1) with green CI.
- Phase 3 merged on `main`:
  - PR #2 (`feat/admin-panel`): embedded admin panel at `/` with email OTP,
    WebAuthn passkeys, queued-deploy cancellation, and digest-pinned rollback.
  - PR #3 (`feat/github-deployments`): GitHub Deployments status reporting via GitHub App.
  - PR #5 (`feat/notifications`): outbound signed webhooks and Slack notifications.
  - PR #6 (`feat/private-registry-auth`): private OCI registry auth (`registries:`)
    across `OciResolver`, `CosignVerifier`, and `OciArtifactSource`.
  - PR #7 (`feat/github-webhook-trigger`): HMAC-verified `POST /v1/webhooks/github`
    deployment trigger with `core/policy::authorize_github_deployment`.
  - PR #8–#9: local dev `Makefile` (`make i up` with Mailpit binary, port `8787`,
    lazy AWS S3 init).
  - PR #10 (`feat/setup-mode-and-rbac`): interactive first-boot `/setup` wizard
    (terminal bootstrap token + SMTP OTP verification), SQLite schema v3, and
    three-tier RBAC (`owner`, `admin`, `member`) with `/users` and `/settings`.
  - PR #11 (`feat/rate-limiting`): bounded in-memory rate limiting (`429` + `Retry-After`)
    for setup, OTP, passkeys, deploy API, and GitHub webhook endpoints.
  - PR #12 (`feat/deploy-detail-and-filters`): `/deploys/{id}` detail page and
    dashboard filters (`project`, `env`, `status`).
  - PR #13 (`feat/webhook-target`): outbound `type: webhook` deploy target with
    optional HMAC-SHA256 signing.
  - PR #15 (`feat/prometheus-metrics`): Prometheus `GET /metrics` endpoint.
  - PR #16 (`ops/packaging`): multi-stage non-root `Dockerfile` and hardened
    `deploy/deployer.service` systemd unit.
  - PR #17 (`feat/sighup-reload`): zero-downtime `SIGHUP` configuration reload
    (with warm JWKS cache preservation and `ExecReload` in systemd).
  - PR #18 (`ci/release-workflow`): `.github/workflows/release.yml` for Linux
    (`x86_64`/`aarch64`) and macOS (`aarch64`) tarballs + `SHA256SUMS.txt`.
  - PR #19 (`feat/k8s-helm-targets`): digest-pinned `type: kubernetes` and
    `type: helm` deploy targets.
  - PR #20 (`feat/industrial-ui-styleguide`): industrial assembly-line UI
    redesign, `/styleguide` component catalog, and two-step `/login` flow.
- Real-environment smoke tests verified:
  - Anonymous OCI tag→digest resolution against live `ghcr.io` (`core/artifact/tests/smoke.rs`).
  - Live `docker compose` (`config --images` digest check, `pull --quiet`, `up --detach --wait`) (`targets/tests/smoke.rs`).
  - Live OpenSSH `ssh` against `sshd` with `command="...",restrict` in `authorized_keys` (`targets/tests/smoke.rs`).
  - Compiled `deployer` binary (`check-config`, `serve`, `/healthz`, `/metrics`, `/setup`, and zero-downtime `SIGHUP` reload).
- Still pending in external environments (requires credentials/clusters/binaries not present locally):
  `cosign` binary verification, `kubectl`/`helm` against a live cluster, AWS S3/CloudFront,
  external SMTP relay, and live GitHub App.

## Schedule

```mermaid
gantt
    title deployer plan
    dateFormat YYYY-MM-DD
    section Phase 0 — foundations
    Workspace, config schema, CI               :done, p0, 2026-12-04, 1d
    section Phase 1 — secure core
    Policy, OIDC, digest, cosign, audit, API   :done, p1, 2026-12-04, 1d
    section Phase 2 — targets
    Compose, SSH, script, S3, webhook, k8s/helm :done, p2, 2026-12-04, 1d
    section Phase 3 — ops & integrations
    Admin panel (OTP, passkeys, rollback)      :done, p3a, 2026-12-04, 1d
    GitHub Deployments & webhook trigger       :done, p3b, 2026-12-04, 1d
    Outbound notifications (webhook, Slack)    :done, p3c, 2026-12-04, 1d
    Private registry auth                      :done, p3d, 2026-12-04, 1d
    Setup mode & RBAC (owner/admin/member)     :done, p3e, 2026-12-04, 1d
    Rate limiting, detail view, /metrics       :done, p3f, 2026-12-04, 1d
    SIGHUP reload, Docker, systemd, release CI :done, p3g, 2026-12-04, 1d
    Industrial UI redesign & /styleguide       :done, p3h, 2026-12-04, 1d
    section Phase 4 — pre-production
    Local real-env smoke tests (ghcr/docker/ssh/SIGHUP) :done, p4a, 2026-12-04, 1d
    External smoke tests (cosign/k8s/S3/GitHub App)     :p4b, 2026-12-07, 4d
```
