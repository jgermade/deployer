#!/bin/sh
# DeployMatic setup: install, reinstall, update or uninstall the `deployer` binary.
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh
#
# Non-interactive:
#
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- install --yes
#   curl -fsSL https://jgermade.github.io/deploymatic/setup.sh | sh -s -- update
#
# Actions: install, reinstall, update, uninstall.
# Options:
#   --version vX.Y.Z   install that release instead of the latest
#   --prefix DIR       install under DIR (default /usr/local; binary in DIR/bin)
#   --service          on Linux with systemd, also set up the deployer service
#   --no-service       never touch the systemd service
#   --purge            on uninstall, also delete /etc/deployer and /var/lib/deployer
#   -y, --yes          assume "yes" to every question
#
# Every archive is checked against the release's SHA256SUMS.txt before it is installed.

set -eu

REPO="jgermade/deploymatic"
BIN_NAME="deployer"
SERVICE_NAME="deployer"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
CONFIG_DIR="/etc/deployer"
DATA_DIR="/var/lib/deployer"

PREFIX="${DEPLOYER_PREFIX:-/usr/local}"
VERSION="${DEPLOYER_VERSION:-}"
ACTION=""
ASSUME_YES=0
SERVICE_MODE="ask"
PURGE=0
TMP_DIR=""

# ---------------------------------------------------------------------------
# Output helpers

if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  C_BOLD="$(printf '\033[1m')"; C_DIM="$(printf '\033[2m')"; C_RED="$(printf '\033[31m')"
  C_GREEN="$(printf '\033[32m')"; C_YELLOW="$(printf '\033[33m')"; C_RESET="$(printf '\033[0m')"
else
  C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_RESET=""
fi

info() { printf '%s\n' "$*" >&2; }
step() { printf '%s==>%s %s\n' "$C_BOLD" "$C_RESET" "$*" >&2; }
ok() { printf '%s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*" >&2; }
warn() { printf '%swarning:%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die() { printf '%serror:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF_USAGE'
usage: setup.sh [install|reinstall|update|uninstall] [options]

With no action, an interactive menu is shown (or, without a terminal,
deployer is installed, or updated if it is already installed).

Options:
  --version vX.Y.Z   install that release instead of the latest
  --prefix DIR       install under DIR (default /usr/local; binary in DIR/bin)
  --service          on Linux with systemd, also set up the deployer service
  --no-service       never touch the systemd service
  --purge            on uninstall, also delete /etc/deployer and /var/lib/deployer
  -y, --yes          assume "yes" to every question
EOF_USAGE
}

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Questions are read from the terminal, so they work with `curl … | sh`.
has_tty() { [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; }

ask() {
  # ask "question" default(y|n) -> returns 0 for yes
  _q="$1"; _def="$2"
  if [ "$ASSUME_YES" -eq 1 ]; then return 0; fi
  if ! has_tty; then [ "$_def" = "y" ]; return; fi
  if [ "$_def" = "y" ]; then _hint="[Y/n]"; else _hint="[y/N]"; fi
  printf '%s %s ' "$_q" "$_hint" >&2
  read -r _ans </dev/tty || _ans=""
  case "$_ans" in
    [yY]|[yY][eE][sS]) return 0 ;;
    [nN]|[nN][oO]) return 1 ;;
    "") [ "$_def" = "y" ] ;;
    *) [ "$_def" = "y" ] ;;
  esac
}

# ---------------------------------------------------------------------------
# Arguments

while [ $# -gt 0 ]; do
  case "$1" in
    install|reinstall|update|upgrade|uninstall|remove)
      [ -z "$ACTION" ] || die "only one action at a time"
      case "$1" in upgrade) ACTION="update" ;; remove) ACTION="uninstall" ;; *) ACTION="$1" ;; esac ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift ;;
    --version=*) VERSION="${1#*=}" ;;
    --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX="$2"; shift ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --service) SERVICE_MODE="yes" ;;
    --no-service) SERVICE_MODE="no" ;;
    --purge) PURGE=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
  shift
done

if [ -n "$VERSION" ]; then
  case "$VERSION" in v*) ;; *) VERSION="v${VERSION}" ;; esac
  printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' \
    || die "invalid version: $VERSION (expected vX.Y.Z)"
fi
case "$PREFIX" in /*) ;; *) die "--prefix must be an absolute path" ;; esac
PREFIX="${PREFIX%/}"
BIN_DIR="${PREFIX}/bin"
BIN_PATH="${BIN_DIR}/${BIN_NAME}"
# The binary has no --version flag, so the installed release is recorded here.
STATE_DIR="${PREFIX}/share/deployer"
VERSION_FILE="${STATE_DIR}/VERSION"

# ---------------------------------------------------------------------------
# Environment

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but was not found"; }

SUDO=""
as_root() {
  # Run a command as root when we are not root; the argument list is passed through as is.
  if [ -n "$SUDO" ]; then "$SUDO" "$@"; else "$@"; fi
}

setup_privileges() {
  # $1: a directory that must be writable
  _dir="$1"
  while [ ! -d "$_dir" ]; do _dir="$(dirname "$_dir")"; done
  if [ "$(id -u)" -eq 0 ] || [ -w "$_dir" ]; then SUDO=""; return; fi
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
    info "${C_DIM}Root privileges are needed for ${1}; you may be asked for your password.${C_RESET}"
  elif command -v doas >/dev/null 2>&1; then
    SUDO="doas"
  else
    die "cannot write to ${1}: run as root or pass --prefix to a writable directory"
  fi
}

detect_target() {
  _os="$(uname -s)"; _arch="$(uname -m)"
  case "$_os" in
    Linux)
      case "$_arch" in
        x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
        *) die "unsupported architecture: $_arch (Linux x86_64 and arm64 are published)" ;;
      esac ;;
    Darwin)
      case "$_arch" in
        arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
        *) die "unsupported Mac: $_arch (only Apple silicon builds are published)" ;;
      esac ;;
    *) die "unsupported system: $_os (Linux and macOS are published)" ;;
  esac
  OS="$_os"
}

DOWNLOADER=""
detect_downloader() {
  if command -v curl >/dev/null 2>&1; then DOWNLOADER="curl"
  elif command -v wget >/dev/null 2>&1; then DOWNLOADER="wget"
  else die "curl or wget is required"; fi
}

download() {
  # download URL FILE
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
  else
    wget -q --https-only -O "$2" "$1"
  fi
}

latest_version() {
  # Follow the /releases/latest redirect instead of the API, which is rate-limited.
  _url="https://github.com/${REPO}/releases/latest"
  if [ "$DOWNLOADER" = "curl" ]; then
    _final="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$_url")" || return 1
  else
    _final="$(wget -q --https-only --max-redirect=5 -S --spider "$_url" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')" || return 1
  fi
  _tag="${_final##*/}"
  printf '%s' "$_tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+' || return 1
  printf '%s' "$_tag"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "sha256sum or shasum is required to verify the download"; fi
}

installed_version() {
  if [ -f "$VERSION_FILE" ]; then
    head -n 1 "$VERSION_FILE" | tr -d '[:space:]'
  elif [ -x "$BIN_PATH" ]; then
    printf 'unknown'
  fi
}

has_systemd() {
  [ "$OS" = "Linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

service_installed() { [ -f "$UNIT_PATH" ]; }

service_active() { has_systemd && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; }

# ---------------------------------------------------------------------------
# Steps

resolve_version() {
  if [ -z "$VERSION" ]; then
    step "Looking up the latest release"
    VERSION="$(latest_version)" || die "could not determine the latest release of ${REPO}"
  fi
}

install_binary() {
  resolve_version
  _archive="${BIN_NAME}-${VERSION}-${TARGET}.tar.gz"
  _base="https://github.com/${REPO}/releases/download/${VERSION}"
  TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deployer-setup)"

  step "Downloading ${_archive}"
  download "${_base}/${_archive}" "${TMP_DIR}/${_archive}" \
    || die "download failed: ${_base}/${_archive}"
  download "${_base}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt" \
    || die "download failed: ${_base}/SHA256SUMS.txt"

  step "Verifying the checksum"
  _expected="$(awk -v f="$_archive" '$2 == f || $2 == "*" f { print $1 }' "${TMP_DIR}/SHA256SUMS.txt" | head -n 1)"
  [ -n "$_expected" ] || die "${_archive} is not listed in SHA256SUMS.txt"
  _actual="$(sha256_of "${TMP_DIR}/${_archive}")"
  [ "$_expected" = "$_actual" ] || die "checksum mismatch for ${_archive} (expected ${_expected}, got ${_actual})"
  ok "SHA-256 ${_actual}"

  tar -xzf "${TMP_DIR}/${_archive}" -C "$TMP_DIR" "$BIN_NAME" \
    || die "the archive does not contain '${BIN_NAME}'"
  [ -f "${TMP_DIR}/${BIN_NAME}" ] && [ ! -L "${TMP_DIR}/${BIN_NAME}" ] \
    || die "unexpected archive content"
  printf '%s\n' "$VERSION" >"${TMP_DIR}/VERSION"

  setup_privileges "$PREFIX"
  step "Installing ${BIN_PATH}"
  as_root mkdir -p "$BIN_DIR" "$STATE_DIR"
  # Copy next to the target, then rename: a running service keeps its old inode.
  as_root cp "${TMP_DIR}/${BIN_NAME}" "${BIN_PATH}.new"
  as_root chmod 0755 "${BIN_PATH}.new"
  as_root mv -f "${BIN_PATH}.new" "$BIN_PATH"
  as_root cp "${TMP_DIR}/VERSION" "$VERSION_FILE"
  as_root chmod 0644 "$VERSION_FILE"
  ok "deployer ${VERSION} installed in ${BIN_PATH}"

  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) warn "${BIN_DIR} is not in your PATH" ;;
  esac
}

setup_service() {
  [ "$SERVICE_MODE" = "no" ] && return 0
  has_systemd || { [ "$SERVICE_MODE" = "yes" ] && warn "systemd not found; skipping the service"; return 0; }
  if [ "$BIN_PATH" != "/usr/local/bin/${BIN_NAME}" ]; then
    [ "$SERVICE_MODE" = "yes" ] && warn "the service unit expects /usr/local/bin/${BIN_NAME}; skipping it for --prefix ${PREFIX}"
    return 0
  fi
  if [ "$SERVICE_MODE" = "ask" ]; then
    ask "Set up the systemd service (user '${SERVICE_NAME}', ${CONFIG_DIR}, ${DATA_DIR})?" n || return 0
  fi

  setup_privileges /etc
  _raw="https://raw.githubusercontent.com/${REPO}/${VERSION}"
  [ -n "$TMP_DIR" ] || TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t deployer-setup)"

  step "Setting up the systemd service"
  if ! id "$SERVICE_NAME" >/dev/null 2>&1; then
    _nologin="/usr/sbin/nologin"; [ -x "$_nologin" ] || _nologin="/bin/false"
    as_root useradd --system --home-dir "$DATA_DIR" --shell "$_nologin" "$SERVICE_NAME" \
      || die "could not create the '${SERVICE_NAME}' user"
    ok "created system user '${SERVICE_NAME}'"
  fi

  as_root mkdir -p "$CONFIG_DIR" "$DATA_DIR"
  as_root chown "${SERVICE_NAME}:${SERVICE_NAME}" "$DATA_DIR"
  as_root chmod 0700 "$DATA_DIR"

  if [ ! -f "${CONFIG_DIR}/deployer.yaml" ]; then
    download "${_raw}/examples/deployer.yaml" "${TMP_DIR}/deployer.yaml" \
      || die "could not download the example configuration"
    as_root cp "${TMP_DIR}/deployer.yaml" "${CONFIG_DIR}/deployer.yaml"
    as_root chmod 0644 "${CONFIG_DIR}/deployer.yaml"
    ok "example configuration written to ${CONFIG_DIR}/deployer.yaml"
  else
    info "${C_DIM}Keeping the existing ${CONFIG_DIR}/deployer.yaml${C_RESET}"
  fi

  download "${_raw}/deploy/deployer.service" "${TMP_DIR}/deployer.service" \
    || die "could not download the systemd unit"
  as_root cp "${TMP_DIR}/deployer.service" "$UNIT_PATH"
  as_root chmod 0644 "$UNIT_PATH"
  as_root systemctl daemon-reload
  as_root systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || warn "could not enable ${SERVICE_NAME}.service"
  ok "installed ${UNIT_PATH} (enabled)"
}

restart_service_if_running() {
  if service_active; then
    setup_privileges /etc
    step "Restarting ${SERVICE_NAME}.service"
    as_root systemctl restart "$SERVICE_NAME" || warn "restart failed; check: journalctl -u ${SERVICE_NAME}"
    ok "${SERVICE_NAME}.service restarted"
  fi
}

next_steps() {
  info ""
  info "${C_BOLD}Next steps${C_RESET}"
  if service_installed; then
    if service_active; then
      info "  Logs:     journalctl -u ${SERVICE_NAME} -f"
    else
      info "  1. Edit ${CONFIG_DIR}/deployer.yaml (issuers, projects, environments)."
      info "  2. Check it:  ${BIN_NAME} check-config ${CONFIG_DIR}/deployer.yaml"
      info "  3. Start it:  sudo systemctl start ${SERVICE_NAME}"
    fi
  else
    info "  1. Start from the example: https://github.com/${REPO}/blob/main/examples/deployer.yaml"
    info "  2. Check it:  ${BIN_NAME} check-config deployer.yaml"
    info "  3. Serve it:  ${BIN_NAME} serve deployer.yaml"
  fi
  info "  Put it behind a TLS-terminating reverse proxy, then open the admin panel to finish setup."
}

# ---------------------------------------------------------------------------
# Actions

do_install() {
  _current="$(installed_version)"
  if [ -n "$_current" ] && [ "${1:-}" != "force" ]; then
    info "deployer ${_current} is already installed in ${BIN_PATH}."
    info "Use 'update' to move to the latest release or 'reinstall' to install again."
    return 0
  fi
  install_binary
  setup_service
  restart_service_if_running
  next_steps
}

do_update() {
  _current="$(installed_version)"
  if [ -z "$_current" ]; then
    info "deployer is not installed in ${BIN_PATH}; installing it."
    do_install
    return
  fi
  resolve_version
  if [ "$_current" = "$VERSION" ]; then
    ok "deployer ${_current} is already the latest release"
    return 0
  fi
  info "Updating deployer ${_current} -> ${VERSION}"
  install_binary
  restart_service_if_running
}

do_uninstall() {
  _current="$(installed_version)"
  if [ -z "$_current" ] && ! service_installed; then
    info "deployer is not installed in ${BIN_PATH}; nothing to do."
    return 0
  fi
  ask "Uninstall deployer ${_current:+${_current} }from ${BIN_PATH}?" n || { info "Aborted."; return 0; }

  if service_installed; then
    setup_privileges /etc
    step "Removing ${SERVICE_NAME}.service"
    if has_systemd; then
      as_root systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    as_root rm -f "$UNIT_PATH"
    if has_systemd; then as_root systemctl daemon-reload || true; fi
    ok "service removed"
  fi

  setup_privileges "$PREFIX"
  step "Removing ${BIN_PATH}"
  as_root rm -f "$BIN_PATH" "$VERSION_FILE"
  as_root rmdir "$STATE_DIR" 2>/dev/null || true
  ok "binary removed"

  _have_data=0
  [ -d "$CONFIG_DIR" ] && _have_data=1
  [ -d "$DATA_DIR" ] && _have_data=1
  if [ "$_have_data" -eq 1 ]; then
    if [ "$PURGE" -eq 1 ] || { [ "$ASSUME_YES" -eq 0 ] && ask "Also delete ${CONFIG_DIR} and ${DATA_DIR} (configuration, database, audit log)?" n; }; then
      setup_privileges /etc
      as_root rm -rf "$CONFIG_DIR" "$DATA_DIR"
      ok "configuration and data deleted"
    else
      info "${C_DIM}Kept ${CONFIG_DIR} and ${DATA_DIR}; pass --purge to delete them.${C_RESET}"
    fi
  fi
  if id "$SERVICE_NAME" >/dev/null 2>&1 && [ "$PURGE" -eq 1 ]; then
    as_root userdel "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  ok "deployer uninstalled"
}

menu() {
  _current="$(installed_version)"
  info ""
  info "${C_BOLD}DeployMatic setup${C_RESET}"
  if [ -n "$_current" ]; then
    info "Installed: deployer ${_current} in ${BIN_PATH}"
  else
    info "deployer is not installed (target: ${BIN_PATH})"
  fi
  info ""
  info "  1) Install"
  info "  2) Reinstall"
  info "  3) Update to the latest release"
  info "  4) Uninstall"
  info "  q) Quit"
  info ""
  if [ -n "$_current" ]; then _def="3"; else _def="1"; fi
  printf 'Choose an option [%s]: ' "$_def" >&2
  read -r _choice </dev/tty || _choice="q"
  [ -n "$_choice" ] || _choice="$_def"
  case "$_choice" in
    1|i|install) ACTION="install" ;;
    2|r|reinstall) ACTION="reinstall" ;;
    3|u|update) ACTION="update" ;;
    4|uninstall) ACTION="uninstall" ;;
    q|Q|quit|exit) info "Bye."; exit 0 ;;
    *) die "unknown option: ${_choice}" ;;
  esac
}

# ---------------------------------------------------------------------------
# Main

detect_target
detect_downloader
need tar
need uname
need mktemp

if [ -z "$ACTION" ]; then
  if [ "$ASSUME_YES" -eq 0 ] && has_tty; then
    menu
  elif [ -n "$(installed_version)" ]; then
    ACTION="update"
  else
    ACTION="install"
  fi
fi

case "$ACTION" in
  install) do_install ;;
  reinstall) do_install force ;;
  update) do_update ;;
  uninstall) do_uninstall ;;
esac
