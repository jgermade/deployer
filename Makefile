.PHONY: i up install-mailpit check clean-tmp

CONFIG ?= examples/local.yaml
MAILPIT_SMTP ?= 127.0.0.1:1025
MAILPIT_UI ?= 127.0.0.1:8025
LOCAL_MAILPIT := .tmp/bin/mailpit

# Install local development dependencies if missing (idempotent).
# Allows running `make i up` in one command.
i:
	@if command -v mailpit >/dev/null 2>&1 || [ -x "$(LOCAL_MAILPIT)" ]; then \
		echo "mailpit already installed."; \
	else \
		$(MAKE) install-mailpit; \
	fi

# Start the local development environment: Mailpit (SMTP + web UI) and deployer.
# No Docker required; uses `mailpit` from PATH or `.tmp/bin/mailpit`.
up:
	@mkdir -p .tmp
	@MAILPIT_BIN="$$(command -v mailpit 2>/dev/null || true)"; \
	if [ -z "$$MAILPIT_BIN" ] && [ -x "$(LOCAL_MAILPIT)" ]; then \
		MAILPIT_BIN="$(LOCAL_MAILPIT)"; \
	fi; \
	if [ -z "$$MAILPIT_BIN" ]; then \
		echo "mailpit binary not found in PATH or $(LOCAL_MAILPIT)."; \
		echo "Install it via your package manager (e.g. 'brew install mailpit') or run: make i up"; \
		exit 1; \
	fi; \
	echo "Starting Mailpit (SMTP $(MAILPIT_SMTP), UI http://$(MAILPIT_UI))..."; \
	"$$MAILPIT_BIN" --smtp "$(MAILPIT_SMTP)" --listen "$(MAILPIT_UI)" --quiet & \
	MAILPIT_PID=$$!; \
	trap 'kill $$MAILPIT_PID 2>/dev/null || true; wait $$MAILPIT_PID 2>/dev/null || true' INT TERM EXIT; \
	echo "Starting deployer (Admin panel: http://localhost:8080, login email: admin@example.com)..."; \
	cargo run -p deployer -- serve "$(CONFIG)"

# Download the official Mailpit binary into .tmp/bin/mailpit (no Docker, no sudo).
install-mailpit:
	@mkdir -p .tmp/bin
	@OS="$$(uname -s | tr '[:upper:]' '[:lower:]')"; \
	ARCH="$$(uname -m)"; \
	case "$$ARCH" in \
		x86_64) ARCH="amd64" ;; \
		aarch64|arm64) ARCH="arm64" ;; \
		*) echo "Unsupported architecture: $$ARCH"; exit 1 ;; \
	esac; \
	URL="https://github.com/axllent/mailpit/releases/latest/download/mailpit-$${OS}-$${ARCH}.tar.gz"; \
	echo "Downloading $$URL ..."; \
	curl -fsSL "$$URL" | tar -xz -C .tmp/bin mailpit; \
	chmod +x "$(LOCAL_MAILPIT)"; \
	echo "Installed $$($(LOCAL_MAILPIT) version)"

# Run local verification commands from STACK.md.
check:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

# Reset the local SQLite database used by `make up`.
clean-tmp:
	rm -f .tmp/deployer.db .tmp/deployer.db-wal .tmp/deployer.db-shm
