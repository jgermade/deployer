# deployer — overview (2026-12-05)

A self-hosted deploy server built around an explicit **4-stage assembly-line
pipeline**:

```
01 TRIGGER ──► 02 FETCH ──► 03 TRANSFORM ──► 04 DELIVERY
```

1. **Trigger**: an external event or operator action requests a deploy (OIDC JWT
   on `POST /v1/deploys`, HMAC-verified GitHub `deployment` webhook on
   `POST /v1/webhooks/github`, or authenticated admin rollback/manual trigger).
   `core/policy` is the sole authority deciding whether the identity may deploy
   that project to that environment.
2. **Fetch**: validates `version` against `version_pattern`, resolves the
   artifact once to an immutable digest/checksum, verifies cryptographic
   provenance (`cosign` / checksum), and retrieves the artifact (OCI image
   reference or ORAS file layers; planned: GitHub Release assets and verified
   HTTPS archives).
3. **Transform**: optional, sandboxed, shell-free preparation of fetched file
   artifacts before delivery (`none`, `extract_tar`, `subdir`, `strip_prefix`;
   planned: `.tar.gz` and `.zip` extraction). Enforces strict safety bounds: no
   path traversal, no symlinks/hardlinks/devices, bounded file count and total
   uncompressed bytes.
4. **Delivery**: hands the digest-pinned reference or transformed asset tree to
   the configured destination (`ssh`, `compose`, `s3` + CloudFront,
   `kubernetes`, `helm`, `webhook`, `script`). Every deploy and every
   configuration change is recorded in an append-only SQLite audit log.

## Security & Architecture Invariants

- Authorization by declarative policy in `core/policy` (pure, zero I/O).
- Deploy by immutable digest/checksum, never by mutable tag.
- Zero shell execution anywhere; explicit argument lists and scrubbed
  environments (`targets/src/process.rs`).
- Serialized queue per `(project, environment)` so deploys never overlap.
- Embedded single-binary admin SPA built with **Vite+** (`vite-plus`) and
  **jq79** (`jq79({ safeEval: true })`), keeping strict CSP
  (`script-src 'self'; style-src 'self'`).
- Every configuration mutation (SMTP, operators/roles, targets, SSH keypairs,
  integrations, projects/triggers) is recorded in `admin_audit_log` with
  `actor_email`, exact `actor_role` at the time of change, and redacted details.

## Status (2026-12-05)

- **Phases 0–3 (done, merged on `main`, PRs #1–#27)**:
  - Core OIDC, policy, OCI digest resolution, cosign verification, SQLite audit
    and queue, deploy API, GitHub Deployments & webhook trigger, notifications,
    private registry auth, rate limiting, Prometheus `/metrics`, `SIGHUP`
    reload, Docker/systemd/release CI.
  - All 7 targets implemented: `compose`, `ssh`, `s3`, `script`, `webhook`,
    `kubernetes`, `helm`.
  - Embedded **Vite+ / jq79** high-contrast industrial SPA (`/`, `/projects`,
    `/targets` + ed25519 SSH keypair generation, `/integrations`, `/users`,
    `/audit`, `/settings`, `/passkeys`, `/styleguide`, tabbed `/setup`).
  - Append-only `admin_audit_log` (SQLite schema v4) capturing `actor_email` +
    `actor_role` on every configuration mutation with secret redaction.
  - Local real-environment smoke tests verified (`ghcr.io`, `docker compose`,
    OpenSSH `sshd` with `command=` pinning, `deployer serve` + `SIGHUP`).
- **Phase 4 — 4-Stage Pipeline & External Smoke Tests (in progress)**:
  - Formalize the 4-stage pipeline (`Trigger → Fetch → Transform → Delivery`)
    in `targets/src/transform.rs`, `server/src/pipeline.rs`, and the SPA
    (`/projects` 4-station builder, `/deploys/:id` 4-stage tracker).
  - Planned next: gzip/zip archive extraction (`flate2`/`zip`, pending
    dependency approval), GitHub Release asset fetcher, live hot-sync of
    UI-managed projects/targets into the active runtime pipeline, and external
    smoke tests (`cosign`, live K8s/Helm cluster, AWS S3/CloudFront, live
    GitHub App).

## Schedule

```mermaid
gantt
    title deployer plan (2026-12-05)
    dateFormat YYYY-MM-DD
    section Completed Foundations (Phases 0-3)
    Core, 7 targets, RBAC, metrics, release CI  :done, p0, 2026-12-04, 1d
    Vite+ / jq79 SPA & append-only audit log    :done, p1, 2026-12-05, 1d
    Local smoke tests (ghcr/docker/ssh/SIGHUP)  :done, p2, 2026-12-05, 1d
    section Phase 4 — 4-Stage Pipeline
    Transform stage & 4-stage pipeline UI       :active, p4a, 2026-12-05, 1d
    Live runtime sync for UI-managed pipelines  :p4b, after p4a, 2d
    GitHub Release fetcher & .tar.gz/.zip       :p4c, after p4b, 2d
    External smoke tests (cosign/k8s/S3/GH App) :p4d, after p4c, 3d
```
