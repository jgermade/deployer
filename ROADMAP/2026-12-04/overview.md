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

## Status (end of 2026-12-04 session)

- Phases 0–2 are implemented on branch `claude/gallant-allen-pw4ty5` (no PR yet).
  All `STACK.md` verification commands pass locally (138 tests).
- Work continues in a new session and branch. Start from
  `RECORD/2026-12-04.phase-3-planning` (open decisions and pending checks).
- Verified only with fakes so far (need a real environment): cosign binary,
  ssh, docker daemon (compose up), AWS S3/CloudFront calls, OCI registry
  resolution against ghcr.io. CI has never run on GitHub.

## Schedule

```mermaid
gantt
    title deployer plan
    dateFormat YYYY-MM-DD
    section Phase 0 — foundations
    Workspace, config schema, CI          :done, p0, 2026-12-04, 1d
    section Phase 1 — secure core
    Policy, OIDC, digest, cosign, audit, API :done, p1, 2026-12-04, 1d
    section Phase 2 — targets
    Compose, SSH, script, S3              :done, p2, 2026-12-04, 1d
    section Phase 3 — proposed (pending decisions)
    Admin: email + OTP and passkeys       :p3a, 2026-12-07, 10d
    GitHub Deployments integration        :p3b, after p3a, 7d
    Rollback, notifications               :p3c, after p3b, 7d
```
