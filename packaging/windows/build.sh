#!/usr/bin/env bash
# Builds the Windows installer (MSI) of the Meiscope collector with WiX v7,
# core only. The program inside is built with -tags msi.
#
# The WiX version is pinned exactly and the downloaded package is compared
# with a fixed SHA-512 before it runs; a mismatch stops the build. The three
# values below are the one place they are set (the workflow passes them).
#
# Signing: none. The build signs nothing and calls nothing. A later job can add
# it at the clearly marked place below; the switch stays off by default.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"

VERSION="${VERSION:-$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')}"
VERSION="${VERSION:-0.0.0-dev}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"

# WiX Toolset, pinned exactly. The package is checked against WIX_SHA512.
WIX_VERSION="${WIX_VERSION:-7.0.1}"
WIX_URL="${WIX_URL:-https://github.com/wixtoolset/wix/releases/download/v${WIX_VERSION}/wix-${WIX_VERSION}.zip}"
WIX_SHA512="${WIX_SHA512:-REPLACE-WITH-THE-SHA-512-OF-THE-PINNED-WIX-PACKAGE}"

if [ "$WIX_SHA512" = "REPLACE-WITH-THE-SHA-512-OF-THE-PINNED-WIX-PACKAGE" ]; then
  echo "the SHA-512 of the pinned WiX package is not set; pin it in the workflow" >&2
  exit 1
fi

# 1. The program, for windows/amd64, with the msi tag.
mkdir -p dist/msi
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags msi \
  -ldflags "-s -w -X github.com/uvamai/meiscope-collector/internal/platform.Version=${VERSION} -X github.com/uvamai/meiscope-collector/internal/platform.Commit=${COMMIT}" \
  -o dist/msi/meiscope-collector.exe ./cmd/meiscope-collector

# 2. The pinned WiX package, checked before it runs.
WIX_DIR="dist/.wix-${WIX_VERSION}"
if [ ! -x "${WIX_DIR}/wix.exe" ] && [ ! -x "${WIX_DIR}/wix" ]; then
  WIX_ZIP="dist/.wix-${WIX_VERSION}.zip"
  curl -fsSL "$WIX_URL" -o "$WIX_ZIP"
  actual="$(sha512sum "$WIX_ZIP" | awk '{print $1}')"
  if [ "$actual" != "$WIX_SHA512" ]; then
    echo "the WiX package has the SHA-512 $actual, not the pinned $WIX_SHA512" >&2
    rm -f "$WIX_ZIP"
    exit 1
  fi
  mkdir -p "$WIX_DIR"
  unzip -q "$WIX_ZIP" -d "$WIX_DIR"
  rm -f "$WIX_ZIP"
fi

# 3. The MSI. Per machine only, fixed upgrade code, downgrade blocked. The
#    launch conditions refuse an older Windows and another install folder.
WIX="${WIX_DIR}/wix.exe"
[ -x "$WIX" ] || WIX="${WIX_DIR}/wix"

"$WIX" build packaging/windows/meiscope-collector.wxs \
  -d "Version=${VERSION}" \
  -acceptEula wix7 \
  -o "dist/meiscope-collector_${VERSION}_windows_amd64.msi"

# 4. Signing: none. This build signs nothing and calls nothing.
#
# A later job that adds signing turns this on:
# if [ "${SIGN_WINDOWS:-0}" = "1" ]; then
#   <the signing step, left out here>
# fi

echo "built dist/meiscope-collector_${VERSION}_windows_amd64.msi"
