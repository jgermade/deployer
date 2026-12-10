.PHONY: i install up install-mailpit check clean-tmp

CONFIG ?= examples/local.yaml
MAILPIT_SMTP ?= 127.0.0.1:1025
MAILPIT_UI ?= 127.0.0.1:8025
LOCAL_MAILPIT := .tmp/bin/mailpit
GATE ?=
GATE_SSH_PORT ?= 2222
GATE_SSH_KEY ?=

MIN_RUST_VERSION := 1.89.0
MAILPIT_VERSION ?= v1.34.1

# Alias for `make install` (supports `make i up`).
i: install

# Verify required tool versions and install missing local dev dependencies.
install:
	@set -e; \
	ver_ge() { \
		awk -v a="$$1" -v b="$$2" 'BEGIN { \
			split(a, av, "."); split(b, bv, "."); \
			for (i = 1; i <= 3; i++) { \
				ai = av[i] + 0; bi = bv[i] + 0; \
				if (ai > bi) exit 0; \
				if (ai < bi) exit 1; \
			} \
			exit 0; \
		}'; \
	}; \
	if ! command -v rustc >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then \
		echo "error: rustc and cargo (>= $(MIN_RUST_VERSION)) are required. Install via https://rustup.rs"; \
		exit 1; \
	fi; \
	RUST_VER="$$(rustc --version | awk '{print $$2}')"; \
	if ! ver_ge "$$RUST_VER" "$(MIN_RUST_VERSION)"; then \
		echo "error: rustc $$RUST_VER is too old; >= $(MIN_RUST_VERSION) is required (run 'rustup update stable')."; \
		exit 1; \
	fi; \
	echo "rustc $$RUST_VER (>= $(MIN_RUST_VERSION)) OK"; \
	if ! cargo fmt --version >/dev/null 2>&1; then \
		if command -v rustup >/dev/null 2>&1; then \
			echo "Installing missing rustup component: rustfmt..."; \
			rustup component add rustfmt; \
		else \
			echo "error: cargo fmt (rustfmt) is required"; \
			exit 1; \
		fi; \
	fi; \
	if ! cargo clippy --version >/dev/null 2>&1; then \
		if command -v rustup >/dev/null 2>&1; then \
			echo "Installing missing rustup component: clippy..."; \
			rustup component add clippy; \
		else \
			echo "error: cargo clippy is required"; \
			exit 1; \
		fi; \
	fi; \
	echo "rustfmt + clippy OK"; \
	MIN_MP="$$(echo "$(MAILPIT_VERSION)" | sed 's/^v//')"; \
	MAILPIT_BIN=""; \
	if [ -x "$(LOCAL_MAILPIT)" ]; then \
		MAILPIT_BIN="$(LOCAL_MAILPIT)"; \
	elif command -v mailpit >/dev/null 2>&1; then \
		MAILPIT_BIN="$$(command -v mailpit)"; \
	fi; \
	NEED_MP=1; \
	if [ -n "$$MAILPIT_BIN" ]; then \
		MP_VER="$$("$$MAILPIT_BIN" version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"; \
		if [ -n "$$MP_VER" ] && ver_ge "$$MP_VER" "$$MIN_MP"; then \
			echo "mailpit $$MP_VER (>= $$MIN_MP) OK ($$MAILPIT_BIN)"; \
			NEED_MP=0; \
		else \
			echo "mailpit at $$MAILPIT_BIN is version '$${MP_VER:-unknown}' (< $$MIN_MP); installing $(MAILPIT_VERSION)..."; \
		fi; \
	fi; \
	if [ "$$NEED_MP" -eq 1 ]; then \
		$(MAKE) install-mailpit; \
	fi; \
	cargo fetch

# Download the pinned Mailpit binary into .tmp/bin/mailpit (no Docker, no sudo).
install-mailpit:
	@mkdir -p .tmp/bin
	@OS="$$(uname -s | tr '[:upper:]' '[:lower:]')"; \
	ARCH="$$(uname -m)"; \
	case "$$ARCH" in \
		x86_64) ARCH="amd64" ;; \
		aarch64|arm64) ARCH="arm64" ;; \
		*) echo "Unsupported architecture: $$ARCH"; exit 1 ;; \
	esac; \
	URL="https://github.com/axllent/mailpit/releases/download/$(MAILPIT_VERSION)/mailpit-$${OS}-$${ARCH}.tar.gz"; \
	echo "Downloading $$URL ..."; \
	curl -fsSL "$$URL" | tar -xz -C .tmp/bin mailpit; \
	chmod +x "$(LOCAL_MAILPIT)"; \
	echo "Installed $$($(LOCAL_MAILPIT) version)"

# Build the embedded Vite+ / jq79 admin SPA into web/dist/.
web-build:
	@set -e; \
	if command -v vp >/dev/null 2>&1; then \
		(cd web && vp install && vp build); \
	elif command -v pnpm >/dev/null 2>&1; then \
		pnpm --dir web install --frozen-lockfile && pnpm --dir web run build; \
	elif command -v corepack >/dev/null 2>&1; then \
		corepack pnpm --dir web install --frozen-lockfile && corepack pnpm --dir web run build; \
	elif command -v npm >/dev/null 2>&1; then \
		npm --prefix web install --no-audit --no-fund && npm --prefix web run build; \
	else \
		echo "error: Vite+ (vp), pnpm, or npm is required to build web/."; \
		echo "Install Vite+: curl -fsSL https://vite.plus | bash"; \
		exit 1; \
	fi

# Start the local development environment: Mailpit (SMTP + web UI) and deployer.
# Optional: pass GATE=<subdomain.gate.host> (e.g. `make up GATE=deployer.gate.germade.dev`)
# to expose localhost via intergate (https://github.com/jgermade/intergate) over SSH and
# automatically rewrite `public_url` / OIDC `audience` to `https://<GATE>`.
up: web-build
	@mkdir -p .tmp
	@MAILPIT_BIN=""; \
	if [ -x "$(LOCAL_MAILPIT)" ]; then \
		MAILPIT_BIN="$(LOCAL_MAILPIT)"; \
	elif command -v mailpit >/dev/null 2>&1; then \
		MAILPIT_BIN="$$(command -v mailpit)"; \
	fi; \
	if [ -z "$$MAILPIT_BIN" ]; then \
		echo "mailpit binary not found in $(LOCAL_MAILPIT) or PATH."; \
		echo "Run: make i up"; \
		exit 1; \
	fi; \
	LOCAL_PORT="$$(awk '/^[[:space:]]*listen:[[:space:]]*/ { sub(/.*:/, "", $$2); print $$2; exit }' "$(CONFIG)")"; \
	LOCAL_PORT="$${LOCAL_PORT:-8787}"; \
	RUN_CONFIG="$(CONFIG)"; \
	PUBLIC_URL="http://localhost:$$LOCAL_PORT"; \
	GATE_PID=""; \
	echo "Starting Mailpit (SMTP $(MAILPIT_SMTP), UI http://$(MAILPIT_UI))..."; \
	"$$MAILPIT_BIN" --smtp "$(MAILPIT_SMTP)" --listen "$(MAILPIT_UI)" --quiet & \
	MAILPIT_PID=$$!; \
	cleanup() { \
		if [ -n "$$GATE_PID" ]; then kill "$$GATE_PID" 2>/dev/null || true; wait "$$GATE_PID" 2>/dev/null || true; fi; \
		kill "$$MAILPIT_PID" 2>/dev/null || true; \
		wait "$$MAILPIT_PID" 2>/dev/null || true; \
	}; \
	trap cleanup INT TERM EXIT; \
	if [ -n "$(GATE)" ]; then \
		GATE_FQDN="$$(printf '%s' "$(GATE)" | sed -E 's#^https?://##; s#/.*##')"; \
		case "$$GATE_FQDN" in \
			*.*) ;; \
			*) echo "error: GATE must be <subdomain>.<gate-host> (e.g. deployer.gate.germade.dev)"; exit 1 ;; \
		esac; \
		GATE_SUB="$${GATE_FQDN%%.*}"; \
		GATE_HOST="$${GATE_FQDN#*.}"; \
		PUBLIC_URL="https://$$GATE_FQDN"; \
		RUN_CONFIG=".tmp/local.gate.yaml"; \
		sed -E "s#http://(localhost|127\.0\.0\.1):$$LOCAL_PORT#$$PUBLIC_URL#g" "$(CONFIG)" > "$$RUN_CONFIG"; \
		echo "Opening intergate tunnel: $$PUBLIC_URL -> localhost:$$LOCAL_PORT (ssh -p $(GATE_SSH_PORT) $$GATE_HOST)..."; \
		if [ -n "$(GATE_SSH_KEY)" ]; then \
			ssh -n -N -p "$(GATE_SSH_PORT)" -i "$(GATE_SSH_KEY)" \
				-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 \
				-o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
				-R "$$GATE_SUB:80:localhost:$$LOCAL_PORT" "$$GATE_HOST" & \
		else \
			ssh -n -N -p "$(GATE_SSH_PORT)" \
				-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 \
				-o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
				-R "$$GATE_SUB:80:localhost:$$LOCAL_PORT" "$$GATE_HOST" & \
		fi; \
		GATE_PID=$$!; \
		sleep 1; \
		if ! kill -0 "$$GATE_PID" 2>/dev/null; then \
			echo "error: intergate SSH tunnel exited immediately (check SSH key / port $(GATE_SSH_PORT) / host $$GATE_HOST)."; \
			exit 1; \
		fi; \
	fi; \
	echo "Starting deployer (Admin panel: $$PUBLIC_URL)..."; \
	cargo run -p deployer -- serve "$$RUN_CONFIG"

# Run local verification commands from STACK.md.
check: web-build
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

# Reset the local SQLite database used by `make up`.
clean-tmp:
	rm -f .tmp/deployer.db .tmp/deployer.db-wal .tmp/deployer.db-shm

