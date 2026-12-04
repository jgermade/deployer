## Commands

Run after every change; all must pass before considering a task done.

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

## Scratch space: `.tmp/`

Throwaway files, experiments and command output go in `.tmp/` (git-ignored).
Nothing that must persist lives there.

## Boundaries

Ask before:
- adding or upgrading a dependency
- changing anything under `core/policy/` or `.github/workflows/`
- changing the config schema

Never:
- run commands through a shell; spawn processes with an argument list
- read, print or commit secrets, tokens or `.env` files
- push to `main` or rewrite published history

## Security invariants

- Every authorization decision goes through `core/policy`; no other module decides.
- All external input (JWT claims, versions, paths) is validated before use.
- Deploy by digest, never by mutable tag.
- Any change to policy code comes with tests for the rejection cases
  (wrong `aud`, wrong repo, wrong ref, expired token).

## Git

- Branch per task; small commits with imperative subjects.
- Open a PR; do not merge your own PR without approval.
