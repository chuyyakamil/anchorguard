#!/bin/sh
# AnchorGuard one-line installer — Kamil Solutions (https://anchorguard.kamilsolutions.live)
# Usage: curl -fsSL https://anchorguard.kamilsolutions.live/install.sh | sh
set -eu

REPO="${ANCHORGUARD_REPO:-chuyyakamil/anchorguard}"
VERSION="${ANCHORGUARD_VERSION:-latest}"
INSTALL_DIR="${ANCHORGUARD_INSTALL_DIR:-${PREFIX:+${PREFIX}/bin}}"

log() {
  printf '%s\n' "$*" >&2
}

fail() {
  log "error: $*"
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) printf 'x86_64-unknown-linux-musl' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-musl' ;;
        *) fail "unsupported Linux architecture: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) printf 'x86_64-apple-darwin' ;;
        arm64|aarch64) printf 'aarch64-apple-darwin' ;;
        *) fail "unsupported macOS architecture: $arch" ;;
      esac
      ;;
    *)
      fail "unsupported operating system: $os (build from source with: cargo install --locked --git https://github.com/$REPO anchorguard-cli)"
      ;;
  esac
}

resolve_version() {
  if [ "$VERSION" != "latest" ]; then
    printf '%s' "$VERSION"
    return
  fi

  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  tag="$(curl -fsSL "$api_url" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$tag" ]; then
    fail "could not determine latest release tag from ${api_url}; set ANCHORGUARD_VERSION=v0.2.0 explicitly"
  fi
  printf '%s' "$tag"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "neither sha256sum nor shasum found; cannot verify archive integrity"
  fi
}

main() {
  need_cmd curl
  need_cmd tar
  need_cmd mktemp

  target="$(detect_target)"
  tag="$(resolve_version)"
  archive="anchorguard-${tag}-${target}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${tag}"

  if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
      INSTALL_DIR="/usr/local/bin"
    else
      INSTALL_DIR="${HOME}/.local/bin"
    fi
  fi

  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT INT TERM

  log "Downloading AnchorGuard ${tag} (${target})..."
  curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}"
  if ! curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS" 2>/dev/null; then
    curl -fsSL "${base_url}/SHA256SUMS" -o "${tmpdir}/SHA256SUMS"
  fi

  expected="$(awk -v f="$archive" '$2 == f || $2 == "*" f {print $1}' "${tmpdir}/SHA256SUMS" | head -n 1)"
  if [ -z "$expected" ]; then
    fail "checksum entry for ${archive} not found in SHA256SUMS"
  fi
  actual="$(sha256_file "${tmpdir}/${archive}")"
  if [ "$expected" != "$actual" ]; then
    fail "SHA-256 checksum mismatch for ${archive}: expected ${expected}, got ${actual}"
  fi
  log "Verified SHA-256: ${actual}"

  tar -xzf "${tmpdir}/${archive}" -C "$tmpdir"
  bin_path="$(find "$tmpdir" -type f -name anchorguard | head -n 1)"
  [ -n "$bin_path" ] || fail "anchorguard binary not found inside ${archive}"

  mkdir -p "$INSTALL_DIR"
  install -m 0755 "$bin_path" "${INSTALL_DIR}/anchorguard"

  log ""
  log "Installed AnchorGuard to ${INSTALL_DIR}/anchorguard"
  "${INSTALL_DIR}/anchorguard" --version >&2 || true

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      log ""
      log "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac

  log ""
  log "Quickstart:"
  log "  anchorguard scan ./programs --fail-on high"
  log "  anchorguard scan ./programs --format sarif > anchorguard.sarif.json"
  log "  anchorguard rules"
  log "  anchorguard mcp"
}

main "$@"
