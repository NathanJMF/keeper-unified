#!/usr/bin/env bash
set -euo pipefail

# Build Keeper (Next) Arch Linux package (.pkg.tar.zst) from the local checkout.
# Must be executed as a non-root user (makepkg refuses root).
# Writes resulting package to:
#   target/packages/keeper-<version>-<pkgrel>-x86_64.pkg.tar.zst

SKIP_UI=0
SYNCDEPS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-ui)
      SKIP_UI=1
      shift
      ;;
    --syncdeps)
      SYNCDEPS=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/build-arch-pkg.sh [--skip-ui] [--syncdeps]

Options:
  --skip-ui    Skip `npm ci && npm run build` inside PKGBUILD (requires existing ui/dist/)
  --syncdeps   Pass `-s` to makepkg to install missing Arch dependencies via pacman
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Error: scripts/build-arch-pkg.sh must be run as a non-root user (makepkg does not allow root)." >&2
  exit 1
fi

if ! command -v makepkg >/dev/null 2>&1; then
  echo "Error: makepkg not found on PATH. Run this script on Arch Linux with base-devel installed." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CARGO_TOML="${REPO_ROOT}/Cargo.toml"

if [[ ! -f "${CARGO_TOML}" ]]; then
  echo "Error: Cargo.toml not found at ${CARGO_TOML}" >&2
  exit 1
fi

RAW_VERSION="$(awk '
  /^\[workspace\.package\]/ { in_pkg=1; next }
  /^\[/ { in_pkg=0 }
  in_pkg && /^version[[:space:]]*=/ {
    gsub(/.*=[[:space:]]*"/, "")
    gsub(/".*/, "")
    print
    exit
  }
' "${CARGO_TOML}")"

if [[ -z "${RAW_VERSION}" ]]; then
  echo "Error: Could not parse [workspace.package] version from ${CARGO_TOML}" >&2
  exit 1
fi

# Arch pkgver cannot contain hyphens
PKGVER="${RAW_VERSION//-/_}"
PKG_DIR="${REPO_ROOT}/target/packages"
BUILD_TMP="$(mktemp -d "${TMPDIR:-/var/tmp}/keeper-arch-pkg.XXXXXX")"
trap 'rm -rf "${BUILD_TMP}"' EXIT

echo "=== Building Keeper Arch Linux package (pkgver=${PKGVER}) ==="

cp "${REPO_ROOT}/packaging/arch/PKGBUILD" "${BUILD_TMP}/PKGBUILD"
cp "${REPO_ROOT}/packaging/arch/keeper.install" "${BUILD_TMP}/keeper.install"

# Keep PKGBUILD pkgver synchronized with workspace Cargo.toml
sed -i "s/^pkgver=.*/pkgver=${PKGVER}/" "${BUILD_TMP}/PKGBUILD"

MAKEPKG_ARGS=(-f --noconfirm)
if [[ "${SYNCDEPS}" -eq 1 ]]; then
  MAKEPKG_ARGS+=(-s)
fi

(
  cd "${BUILD_TMP}"
  export KEEPER_LOCAL_SRC="${REPO_ROOT}"
  export KEEPER_SKIP_UI="${SKIP_UI}"
  PKGEXT='.pkg.tar.zst' makepkg "${MAKEPKG_ARGS[@]}"
)

mkdir -p "${PKG_DIR}"
shopt -s nullglob
BUILT_PKGS=("${BUILD_TMP}"/keeper-*-x86_64.pkg.tar.zst)
shopt -u nullglob

if [[ "${#BUILT_PKGS[@]}" -eq 0 ]]; then
  echo "Error: makepkg completed but no keeper-*-x86_64.pkg.tar.zst package was found in ${BUILD_TMP}" >&2
  exit 1
fi

echo "=== Built Arch Linux package(s) ==="
for pkg in "${BUILT_PKGS[@]}"; do
  base="$(basename "${pkg}")"
  cp -f "${pkg}" "${PKG_DIR}/${base}"
  ls -lh "${PKG_DIR}/${base}"
  sha256sum "${PKG_DIR}/${base}"
done
