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

Rollback, own approval flow, web dashboard, notifications, pull/polling mode.
They are tracked as phase 3 in [milestones.md](milestones.md).

## Configuration

YAML, schema v0. The reference example is [`examples/deployer.yaml`](../../examples/deployer.yaml);
the schema lives in `core/config`. Highlights:

- Top-level `issuers` names the trusted OIDC issuers; allow rules reference them by name.
- `allow` is a list of rules; each matches `issuer`, `audience` and an exact `claims`
  map that must include `sub`.
- Targets are tagged by `type`: `ssh`, `compose`, `s3`, `script`.
- Unknown fields are rejected; every validation error is reported at once.

Audit log and deploy history: SQLite.

## Schedule

```mermaid
gantt
    title deployer plan
    dateFormat YYYY-MM-DD
    section Phase 0 — foundations
    Workspace, config schema, CI          :done, p0, 2026-12-04, 1d
    section Phase 1 — secure core
    core/policy + rejection tests         :done, p1b, 2026-12-04, 1d
    OIDC/JWKS validation                  :done, p1a, 2026-12-04, 1d
    Tag to digest, cosign (subprocess)    :done, p1c, 2026-12-04, 1d
    SQLite audit + per-target queue       :done, p1e, 2026-12-04, 1d
    HTTP API                              :done, p1f, 2026-12-04, 1d
    section Phase 2 — targets
    Compose (local)                       :p2a, 2026-12-07, 3d
    SSH                                   :p2b, after p2a, 4d
    S3 (+ CloudFront invalidation)        :p2c, after p2b, 5d
    Script / outbound webhook             :p2d, after p2c, 2d
    section Phase 3 — later
    Rollback, notifications, dashboard    :p3, after p2d, 15d
```
