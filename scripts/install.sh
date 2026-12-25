#!/usr/bin/env bash
# Nexus-IO One-Command Installer (Linux x86_64/ARM64 & macOS ARM64)
# Verifies SHA-256 checksums against release SHA256SUMS.txt before installation.
set -euo pipefail

REPO="${NEXUS_REPO:-aereaco/aerea-nexus}"
VERSION="${NEXUS_VERSION:-latest}"
INSTALL_DIR="${NEXUS_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}" in
  linux)
    case "${ARCH}" in
      x86_64|amd64) TARGET="linux-x86_64" ;;
      aarch64|arm64) TARGET="linux-aarch64" ;;
      armv7l|armv7) TARGET="linux-armv7" ;;
      *) echo "Unsupported Linux architecture: ${ARCH}" >&2; exit 1 ;;
    esac
    ;;
  darwin)
    case "${ARCH}" in
      arm64|aarch64) TARGET="macos-arm64" ;;
      x86_64) TARGET="macos-x86_64" ;;
      *) echo "Unsupported macOS architecture: ${ARCH}" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: ${OS} (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

if [[ "${VERSION}" == "latest" ]]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
  if [[ -z "${TAG}" ]]; then
    echo "Could not resolve latest release tag for ${REPO}. Set NEXUS_VERSION=v0.1.0-beta.1 explicitly." >&2
    exit 1
  fi
else
  TAG="${VERSION}"
fi

ARCHIVE="nexus-io-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
if [[ -z "${EXPECTED}" ]]; then
  echo "Checksum entry for ${ARCHIVE} missing from SHA256SUMS.txt (fail-closed)!" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi
if [[ "${ACTUAL}" != "${EXPECTED}" ]]; then
  echo "SHA-256 mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/nexus-io-${TAG}-${TARGET}/nexus" "${INSTALL_DIR}/nexus"

echo "Installed Nexus-IO (${TAG}) to ${INSTALL_DIR}/nexus"
"${INSTALL_DIR}/nexus" --version || true
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
