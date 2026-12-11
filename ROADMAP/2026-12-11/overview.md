# deployer — overview (2026-12-11)

A self-hosted deploy server, branded **DeployMatic** in the admin UI. It is built around
an explicit **4-stage pipeline**:

```
01 TRIGGER ──► 02 FETCH ──► 03 TRANSFORM ──► 04 TARGETS (delivery)
```

1. **Trigger**: an external event or an operator action requests a deploy. Sources:
   - An OIDC JWT on `POST /v1/deploys`.
   - HMAC-verified GitHub `deployment`/release webhooks, GitLab webhooks or custom
     HMAC webhooks.
   - A manual dispatch from the admin UI.

   `core/policy` is the sole authority deciding whether an identity may deploy that
   project to that environment.
2. **Fetch**: validates `version` against `version_pattern` and resolves the artifact
   once, to an immutable digest or checksum. It verifies provenance (`cosign` or a
   checksum) and retrieves one of:
   - An OCI image.
   - ORAS layers.
   - GitHub Release assets, with an optional wait for assets uploaded after `published`.
   - A verified HTTPS archive.
3. **Transform**: optional, sandboxed, shell-free preparation of the fetched files:
   - `extract_tar` (including `.tar.gz`) and `extract_zip`.
   - `subdir`, `strip_prefix` and `rename`.
   - Sandboxed QuickJS `js`.

   Strict bounds apply: no path traversal, no links or devices, and limits on file count
   and size.
4. **Targets**: hand the digest-pinned reference or the transformed tree to the
   destination: `ssh`, `compose`, `s3` + CloudFront, `kubernetes`, `helm`, `webhook` or
   `script`. S3 supports Cache-Control, no-cache globs and object ACLs.

## Security & Architecture Invariants

- Authorization by declarative policy in `core/policy` (pure, zero I/O).
- Deploy by immutable digest or checksum, never by a mutable tag.
- Zero shell execution anywhere. Commands use explicit argument lists and scrubbed
  environments.
- A serialized queue per `(project, environment)`, so deploys never overlap.
- A single-binary embedded SPA (Vite+ / jq79) under a strict CSP
  (`script-src 'self'; style-src 'self'`).
- Every configuration mutation is recorded in the append-only `admin_audit_log`. This
  includes targets that are deleted automatically.
- Managed secrets (Keys → Secrets) live in the SQLite store (file mode `0600`). Their
  values are never returned by the API, shown in the UI, logged or audited; config only
  holds references, resolved at runtime sync.

## Status (2026-12-11)

- **Phases 0–3 (done)**:
  - Core, all 7 targets, RBAC, notifications, rate limiting, metrics, `SIGHUP` reload
    and release CI.
  - Local smoke tests.
- **Phase 4: 4-stage pipeline (done)**:
  - The Transform stage, including tar.gz and zip extraction.
  - The GitHub Release and HTTPS archive fetchers.
  - Live runtime sync of UI-managed deploys and targets (`server/src/runtime_overlay.rs`).
  - The GitHub App manifest flow and the GitLab integration.
- **Phase 5: admin UI redesign (done, 2026-12-10 → 2026-12-11)**:
  - DeployMatic identity and a mobile-first design system.
  - Passkeys and the new sign-in.
  - Messaging notifications.
  - The four-step deploy builder: cards, sub-modals, a header with name and environment,
    and template variable suggestions.
- **Target ownership (done, 2026-12-11)**:
  - Targets belong to their deploy and are created and edited in step 4.
  - Targets no deploy uses are deleted, and shared targets are flagged.
  - The Targets page became Keys (SSH keypairs).
- **Secrets (done, 2026-12-11)**:
  - Keys → Secrets: named values stored server-side, write-only from the UI.
  - Used as the bearer access token of an HTTPS fetch and as the signing secret of a
    webhook target. A secret in use cannot be deleted.
- **Passkey sign-in without email (done, 2026-12-11)**:
  - Discoverable (resident) passkeys: the browser offers the saved passkeys and the
    server finds the account from the credential.
  - Older passkeys and security keys without resident credentials still work by typing
    the email first.
  - A corrupt stored passkey is skipped instead of blocking the account.
- **Next**:
  - Webhook target options (headers, method, payload template). Pending user approval,
    because they change the config schema.
  - Deciding whether the server should reject shared targets.
  - External smoke tests: `cosign`, a live Kubernetes/Helm cluster, AWS S3/CloudFront,
    and a live GitHub App with the Release asset wait.

## Schedule

```mermaid
gantt
    title deployer plan (2026-12-11)
    dateFormat YYYY-MM-DD
    section Done
    Core, 7 targets, RBAC, metrics, release CI      :done, p0, 2026-12-04, 1d
    4-stage pipeline, fetchers, runtime sync        :done, p4, 2026-12-05, 5d
    Admin UI redesign (DeployMatic)                 :done, p5, 2026-12-10, 2d
    Target ownership in deploys, Keys page          :done, p5b, 2026-12-11, 1d
    Secrets in Keys (fetch token, webhook signing)  :done, p5c, 2026-12-11, 1d
    Passkey sign-in without email                   :done, p5d, 2026-12-11, 1d
    section Next
    Webhook target options (needs approval)         :p6a, 2026-12-12, 2d
    Shared-target policy decision                   :p6b, 2026-12-12, 1d
    External smoke tests (cosign/k8s/S3/GH App)     :p6c, after p6a, 3d
```
