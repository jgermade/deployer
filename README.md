# deployer

A small deploy server: deploy requests are authenticated with OIDC tokens (e.g.
GitHub Actions), authorized by a declarative policy, the artifact is verified with
cosign and deployed **by digest** to the target declared in the server's own
configuration (SSH, docker compose, S3, script).

Status: phase 1 done (OIDC, policy, digest resolution, cosign, audit, HTTP
API); deploy targets come in phase 2. See the
[current plan](ROADMAP/2026-12-04/overview.md).

```bash
cargo run -- check-config examples/deployer.yaml
```

```bash
cargo run -- serve examples/deployer.yaml
```

Requesting a deploy from CI:

```bash
curl -X POST https://deploy.example.com/v1/deploys \
  -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"project":"my-app","environment":"production","version":"v1.2.3"}'
```

The server speaks plain HTTP; put it behind a TLS-terminating reverse proxy.

Repository conventions:

- [`AGENTS.md`](AGENTS.md) and [`STACK.md`](STACK.md) — rules for agents and humans.
- [`ROADMAP/`](ROADMAP/) — project plan by date, with Mermaid Gantt diagrams.
- [`RECORD/`](RECORD/) — project memory (`.WIP` append-only, `.completed` read-only).
