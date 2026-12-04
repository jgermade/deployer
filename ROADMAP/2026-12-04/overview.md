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

## Example configuration (draft — schema not frozen)

```yaml
projects:
  my-app:
    artifact:
      image: ghcr.io/owner/my-app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/my-app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          issuer: https://token.actions.githubusercontent.com
          audience: https://deploy.example.com
          sub: repo:owner/my-app:environment:production
          job_workflow_ref: owner/my-app/.github/workflows/deploy.yml@refs/heads/main
        target:
          type: ssh
          host: prod1.example.com
          command: deploy-compose my-app   # fixed command; digest passed as a validated argument
```

## Schedule

```mermaid
gantt
    title deployer plan
    dateFormat YYYY-MM-DD
    section Phase 0 — foundations
    Workspace, config schema, CI          :p0, 2026-12-07, 4d
    section Phase 1 — secure core
    OIDC/JWKS validation                  :p1a, after p0, 5d
    core/policy + rejection tests         :p1b, after p0, 5d
    Version validation, tag to digest     :p1c, after p1a, 3d
    cosign verification (subprocess)      :p1d, after p1c, 3d
    Audit log + per-target queue          :p1e, after p1b, 4d
    HTTP API                              :p1f, after p1d, 3d
    section Phase 2 — targets
    Compose (local)                       :p2a, after p1f, 3d
    SSH                                   :p2b, after p2a, 4d
    S3 (+ CloudFront invalidation)        :p2c, after p2b, 5d
    Script / outbound webhook             :p2d, after p2c, 2d
    section Phase 3 — later
    Rollback, notifications, dashboard    :p3, after p2d, 15d
```
