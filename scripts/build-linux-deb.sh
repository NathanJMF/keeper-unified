#!/usr/bin/env bash
set -euo pipefail

# Build Keeper (Next) Ubuntu 26.04 LTS / Debian .deb package.
# Stages FHS layout under target/staging/deb/ and writes:
#   target/packages/keeper_<version>_<arch>.deb
#
# Intentionally does NOT ship /etc/apparmor.d/bwrap to avoid dpkg file-ownership
# collisions with Ubuntu's bubblewrap package.

SKIP_UI=0
SKIP_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-ui)
      SKIP_UI=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      SKIP_UI=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/build-linux-deb.sh [--skip-ui] [--skip-build]

Options:
  --skip-ui     Skip `npm ci && npm run build` in crates/keeper-ui/ui (requires existing dist/)
  --skip-build  Skip UI and Rust builds and package already-built release binaries
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CARGO_TOML="${REPO_ROOT}/Cargo.toml"

if [[ ! -f "${CARGO_TOML}" ]]; then
  echo "Error: Cargo.toml not found at ${CARGO_TOML}" >&2
  exit 1
fi

# Extract [workspace.package] version = "X.Y.Z"
VERSION="$(awk '
  /^\[workspace\.package\]/ { in_pkg=1; next }
  /^\[/ { in_pkg=0 }
  in_pkg && /^version[[:space:]]*=/ {
    gsub(/.*=[[:space:]]*"/, "")
    gsub(/".*/, "")
    print
    exit
  }
' "${CARGO_TOML}")"

if [[ -z "${VERSION}" ]]; then
  echo "Error: Could not parse [workspace.package] version from ${CARGO_TOML}" >&2
  exit 1
fi

ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
UI_DIR="${REPO_ROOT}/crates/keeper-ui/ui"
TAURI_DIR="${REPO_ROOT}/crates/keeper-ui/src-tauri"
STAGE_ROOT="${REPO_ROOT}/target/staging/deb/keeper_${VERSION}_${ARCH}"
PKG_DIR="${REPO_ROOT}/target/packages"
DEB_OUT="${PKG_DIR}/keeper_${VERSION}_${ARCH}.deb"

echo "=== Building Keeper .deb (v${VERSION}, arch=${ARCH}) ==="

# 1. Build React/Vite frontend
if [[ "${SKIP_UI}" -eq 0 ]]; then
  echo ">> Building frontend in ${UI_DIR}"
  (cd "${UI_DIR}" && npm ci && npm run build)
fi

if [[ ! -f "${UI_DIR}/dist/index.html" ]]; then
  echo "Error: Frontend dist/index.html missing at ${UI_DIR}/dist/index.html" >&2
  exit 1
fi

# 2. Build Rust workspace release binaries + Tauri desktop binary
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  echo ">> Building workspace release binaries"
  (
    cd "${REPO_ROOT}"
    cargo build --locked --release \
      -p keeper-mcp --bin keeper-connect --bin keeper-runner \
      -p keeper-cli --bin keeper-agent --bin keepassxc-agent \
      -p keeper-vault --bin keeper-vault-worker \
      -p keeper-transports --bin keeper-html-worker \
      -p keeper-platform --bin keeper-prompt \
      -p keeper-ui --bin keeper-daemon
  )

  echo ">> Building Tauri desktop binary in ${TAURI_DIR}"
  if (cd "${TAURI_DIR}" && cargo tauri --version >/dev/null 2>&1); then
    (cd "${TAURI_DIR}" && cargo tauri build --no-bundle --config '{"build":{"beforeBuildCommand":""}}' -- --locked)
  else
    (cd "${TAURI_DIR}" && cargo build --locked --release --features custom-protocol)
  fi
fi

# Locate Tauri desktop binary
DESKTOP_BIN=""
for candidate in \
  "${TAURI_DIR}/target/release/keeper" \
  "${TAURI_DIR}/target/release/keeper-desktop" \
  "${TAURI_DIR}/target/release/Keeper"; do
  if [[ -x "${candidate}" ]]; then
    DESKTOP_BIN="${candidate}"
    break
  fi
done

if [[ -z "${DESKTOP_BIN}" ]]; then
  echo "Error: Tauri desktop binary not found under ${TAURI_DIR}/target/release" >&2
  exit 1
fi

# Verify all 8 workspace Linux binaries exist
WORKSPACE_BIN_DIR="${REPO_ROOT}/target/release"
USR_BINS=(keeper-daemon keeper-connect keeper-agent keepassxc-agent)
LIBEXEC_BINS=(keeper-vault-worker keeper-html-worker keeper-prompt keeper-runner)

for bin in "${USR_BINS[@]}" "${LIBEXEC_BINS[@]}"; do
  if [[ ! -x "${WORKSPACE_BIN_DIR}/${bin}" ]]; then
    echo "Error: Expected release binary missing: ${WORKSPACE_BIN_DIR}/${bin}" >&2
    exit 1
  fi
done

# 3. Stage FHS tree
rm -rf "${STAGE_ROOT}"
install -d -m 0755 \
  "${STAGE_ROOT}/DEBIAN" \
  "${STAGE_ROOT}/usr/bin" \
  "${STAGE_ROOT}/usr/libexec/keeper" \
  "${STAGE_ROOT}/usr/share/keeper/skills" \
  "${STAGE_ROOT}/usr/share/applications" \
  "${STAGE_ROOT}/usr/lib/systemd/user" \
  "${STAGE_ROOT}/usr/share/icons/hicolor/32x32/apps" \
  "${STAGE_ROOT}/usr/share/icons/hicolor/128x128/apps"

install -m 0755 "${DESKTOP_BIN}" "${STAGE_ROOT}/usr/bin/keeper"
for bin in "${USR_BINS[@]}"; do
  install -m 0755 "${WORKSPACE_BIN_DIR}/${bin}" "${STAGE_ROOT}/usr/bin/${bin}"
done
for bin in "${LIBEXEC_BINS[@]}"; do
  install -m 0755 "${WORKSPACE_BIN_DIR}/${bin}" "${STAGE_ROOT}/usr/libexec/keeper/${bin}"
done

install -m 0644 "${REPO_ROOT}/skills/keeper/SKILL.md" \
  "${STAGE_ROOT}/usr/share/keeper/skills/SKILL.md"
install -m 0644 "${REPO_ROOT}/packaging/deb/io.github.keepassxcagentaccess.Keeper.desktop" \
  "${STAGE_ROOT}/usr/share/applications/io.github.keepassxcagentaccess.Keeper.desktop"
install -m 0644 "${REPO_ROOT}/packaging/deb/keeper.service" \
  "${STAGE_ROOT}/usr/lib/systemd/user/keeper.service"
install -m 0644 "${REPO_ROOT}/packaging/deb/keeper-daemon.service" \
  "${STAGE_ROOT}/usr/lib/systemd/user/keeper-daemon.service"

if [[ -f "${TAURI_DIR}/icons/128x128.png" ]]; then
  install -m 0644 "${TAURI_DIR}/icons/128x128.png" \
    "${STAGE_ROOT}/usr/share/icons/hicolor/128x128/apps/io.github.keepassxcagentaccess.Keeper.png"
fi
if [[ -f "${TAURI_DIR}/icons/32x32.png" ]]; then
  install -m 0644 "${TAURI_DIR}/icons/32x32.png" \
    "${STAGE_ROOT}/usr/share/icons/hicolor/32x32/apps/io.github.keepassxcagentaccess.Keeper.png"
fi
if [[ -f "${TAURI_DIR}/icons/icon.png" ]]; then
  install -d -m 0755 "${STAGE_ROOT}/usr/share/icons/hicolor/256x256/apps"
  install -m 0644 "${TAURI_DIR}/icons/icon.png" \
    "${STAGE_ROOT}/usr/share/icons/hicolor/256x256/apps/io.github.keepassxcagentaccess.Keeper.png"
fi

# 4. Compute shared library dependencies via dpkg-shlibdeps when available
BASE_DEPENDS="libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, librsvg2-2, libayatana-appindicator3-1, acl"
SHLIBS_DEPENDS=""

if command -v dpkg-shlibdeps >/dev/null 2>&1; then
  SHLIB_TMP="$(mktemp -d)"
  trap 'rm -rf "${SHLIB_TMP}"' EXIT
  mkdir -p "${SHLIB_TMP}/debian"
  cat > "${SHLIB_TMP}/debian/control" <<EOF
Source: keeper
Section: utils
Priority: optional
Maintainer: Keeper Maintainers <keeper@localhost>

Package: keeper
Architecture: ${ARCH}
Description: Keeper credential broker
EOF

  BIN_LIST=(
    "${STAGE_ROOT}/usr/bin/keeper"
    "${STAGE_ROOT}/usr/bin/keeper-daemon"
    "${STAGE_ROOT}/usr/bin/keeper-connect"
    "${STAGE_ROOT}/usr/bin/keeper-agent"
    "${STAGE_ROOT}/usr/bin/keepassxc-agent"
    "${STAGE_ROOT}/usr/libexec/keeper/keeper-vault-worker"
    "${STAGE_ROOT}/usr/libexec/keeper/keeper-html-worker"
    "${STAGE_ROOT}/usr/libexec/keeper/keeper-prompt"
    "${STAGE_ROOT}/usr/libexec/keeper/keeper-runner"
  )

  if (cd "${SHLIB_TMP}" && dpkg-shlibdeps -Odebian/substvars --ignore-missing-info "${BIN_LIST[@]}" >/dev/null 2>&1); then
    if [[ -f "${SHLIB_TMP}/debian/substvars" ]]; then
      SHLIBS_DEPENDS="$(sed -n 's/^shlibs:Depends=//p' "${SHLIB_TMP}/debian/substvars" | head -n 1)"
    fi
  else
    echo "Warning: dpkg-shlibdeps could not resolve all symbols; using explicit base Depends." >&2
  fi
fi

# Merge base Depends with any additional shlibs dependencies (deduplicated by package name)
FINAL_DEPENDS="${BASE_DEPENDS}"
if [[ -n "${SHLIBS_DEPENDS}" ]]; then
  IFS=',' read -r -a SHLIB_ITEMS <<< "${SHLIBS_DEPENDS}"
  for raw_item in "${SHLIB_ITEMS[@]}"; do
    item="$(echo "${raw_item}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -z "${item}" ]] && continue
    pkg_name="${item%% *}"
    pkg_escaped="$(printf '%s' "${pkg_name}" | sed 's/[.[\\*^$+?{}|()]/\\&/g')"
    if ! printf ', %s,' "${FINAL_DEPENDS}" | grep -qE ",[[:space:]]*${pkg_escaped}([[:space:]]|\\(|,|\\|)"; then
      FINAL_DEPENDS="${FINAL_DEPENDS}, ${item}"
    fi
  done
fi

INSTALLED_SIZE="$(du -sk "${STAGE_ROOT}/usr" | awk '{print $1}')"

cat > "${STAGE_ROOT}/DEBIAN/control" <<EOF
Package: keeper
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Keeper Maintainers <keeper@localhost>
Homepage: https://github.com/NathanJMF/keeper-unified
Depends: ${FINAL_DEPENDS}
Recommends: bubblewrap, gnome-keyring | kwallet, xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-kde, zenity
Description: Cross-platform KeePass credential broker and vault workspace
 Keeper unifies KeePass .kdbx vault management with a hardened 4-tier
 agent credential broker, zero-knowledge HTTPS placeholder proxy,
 streaming-redacted command runner, pure-Rust SSH/SFTP, and slim MCP server.
EOF

cat > "${STAGE_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "${STAGE_ROOT}/DEBIAN/postinst"

cat > "${STAGE_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "${STAGE_ROOT}/DEBIAN/postrm"

# 5. Build .deb archive
mkdir -p "${PKG_DIR}"
dpkg-deb --build --root-owner-group "${STAGE_ROOT}" "${DEB_OUT}"

echo "=== Built Debian package ==="
ls -lh "${DEB_OUT}"
sha256sum "${DEB_OUT}"
