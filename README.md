# deployer

A small deploy server: deploy requests are authenticated with OIDC tokens (e.g.
GitHub Actions), authorized by a declarative policy, the artifact is verified with
cosign and deployed **by digest** to the target declared in the server's own
configuration (SSH, docker compose, S3, script).

Status: phase 0 (configuration schema and validation). See the
[current plan](ROADMAP/2026-12-04/overview.md).

```bash
cargo run -- check-config examples/deployer.yaml
```

Repository conventions:

- [`AGENTS.md`](AGENTS.md) and [`STACK.md`](STACK.md) — rules for agents and humans.
- [`ROADMAP/`](ROADMAP/) — project plan by date, with Mermaid Gantt diagrams.
- [`RECORD/`](RECORD/) — project memory (`.WIP` append-only, `.completed` read-only).
