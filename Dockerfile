# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS web-builder
WORKDIR /web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web ./
RUN pnpm run build

FROM rust:1.89-bookworm AS builder
WORKDIR /src

# Build the release binary from the workspace (embedding web/dist/).
COPY Cargo.toml Cargo.lock ./
COPY core ./core
COPY targets ./targets
COPY server ./server
COPY --from=web-builder /web/dist ./web/dist
RUN cargo build --release --locked --bin deployer

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/lib/deployer --create-home --shell /usr/sbin/nologin deployer \
    && mkdir -p /etc/deployer /var/lib/deployer \
    && chown deployer:deployer /var/lib/deployer

COPY --from=builder /src/target/release/deployer /usr/local/bin/deployer

USER deployer
WORKDIR /var/lib/deployer
VOLUME ["/var/lib/deployer"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/deployer"]
CMD ["serve", "/etc/deployer/deployer.yaml"]
