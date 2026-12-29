#!/usr/bin/env bash
# Builds the Windows installer (MSI) of the Meiscope collector with WiX v7,
# core only. The program inside is built with -tags msi. Runs in Git Bash on
# Windows.
#
#   build.sh            the MSI, in dist/
#   build.sh test-msis  two more for the tests of the installer, in dist/msi-test/:
#                       next.msi (a higher version of the same program) and
#                       broken.msi (a still higher one, with a program that fails)
#   build.sh version    only prints the version of the MSI
#
# The WiX version is pinned exactly and the downloaded package is compared
# with a fixed SHA-512 before it is unpacked; a mismatch stops the build. The
# version and the hash are here, in one place.
#
# Signing: none. The build signs nothing and calls nothing. A later job can add
# it at the clearly marked place below; the switch stays off by default.
set -euo pipefail

WIX_VERSION="7.0.1"
WIX_URL="https://github.com/wixtoolset/wix/releases/download/v${WIX_VERSION}/wix-cli-x64.msi"
WIX_SHA512="3ba888962cf29cc6f67a9ef58e0633414254f88ffcde17a48f289caf2e262489556b426d8497ffd5411711002f04161955b5aaefefface756f32ad1b6954a7e6"

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"

# The version of the program: the last tag, without its v. A checkout without tags
# has none, which is no error.
if [ -z "${VERSION:-}" ]; then
  VERSION="$(git describe --tags --abbrev=0 2>/dev/null || true)"
  VERSION="${VERSION#v}"
  VERSION="${VERSION:-0.0.1-dev}"
fi
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"

# Windows Installer knows three numbers and nothing else: 1.2.3-rc.1 is 1.2.3.
msi_version="${VERSION%%[-+]*}"
if ! [[ "$msi_version" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,5})$ ]] ||
  [ "$((10#${BASH_REMATCH[1]}))" -gt 255 ] || [ "$((10#${BASH_REMATCH[2]}))" -gt 255 ] || [ "$((10#${BASH_REMATCH[3]}))" -gt 65535 ]; then
  echo "the version \"$VERSION\" does not begin with three numbers that Windows Installer accepts (255.255.65535 at most)" >&2
  exit 1
fi

# The program, for windows/amd64, with the msi tag.
build_program() {
  mkdir -p dist/msi
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags msi \
    -ldflags "-s -w -X github.com/uvamai/meiscope-collector/internal/platform.Version=${VERSION} -X github.com/uvamai/meiscope-collector/internal/platform.Commit=${COMMIT}" \
    -o dist/msi/meiscope-collector.exe ./cmd/meiscope-collector
}

# The pinned WiX package, checked before it is used. It is an MSI; "msiexec /a" only
# unpacks it and installs nothing. A package that is already there is checked too.
unpack_wix() {
  local package="dist/wix-cli-x64-${WIX_VERSION}.msi" actual
  WIX_DIR="dist/wix-${WIX_VERSION}"
  mkdir -p dist
  [ -f "$package" ] || curl -fsSL --retry 3 "$WIX_URL" -o "$package"
  actual="$(sha512sum "$package" | awk '{print $1}')"
  if [ "$actual" != "$WIX_SHA512" ]; then
    echo "the WiX package has the SHA-512 $actual, not the pinned $WIX_SHA512" >&2
    exit 1
  fi
  rm -rf "$WIX_DIR"
  MSYS2_ARG_CONV_EXCL='*' msiexec /a "$(cygpath -aw "$package")" /qn "TARGETDIR=$(cygpath -aw "$WIX_DIR")"
  WIX="$(find "$WIX_DIR" -type f -name wix.exe | head -n 1)"
  if [ -z "$WIX" ]; then
    echo "there is no wix.exe in the unpacked package" >&2
    exit 1
  fi
  case "$("$WIX" --version)" in
    "$WIX_VERSION" | "$WIX_VERSION"+*) ;;
    *)
      echo "wix.exe is not the version $WIX_VERSION" >&2
      exit 1
      ;;
  esac
}

# build_msi VERSION PROGRAM OUT. Core only: no -ext. For x64, or the program would go
# to the folder for 32-bit programs.
build_msi() {
  "$WIX" build packaging/windows/meiscope-collector.wxs \
    -arch x64 \
    -d "Version=$1" \
    -d "Program=$2" \
    -acceptEula wix7 \
    -pdbtype none \
    -o "$3"
  echo "built $3"
}

case "${1:-msi}" in
  version)
    echo "$msi_version"
    ;;
  msi)
    build_program
    unpack_wix
    build_msi "$msi_version" dist/msi/meiscope-collector.exe "dist/meiscope-collector_${VERSION}_windows_amd64.msi"
    # Signing: none. This build signs nothing and calls nothing.
    #
    # A later job that adds signing turns this on:
    # if [ "${SIGN_WINDOWS:-0}" = "1" ]; then
    #   <the signing step, left out here>
    # fi
    ;;
  test-msis)
    unpack_wix
    mkdir -p dist/msi-test
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/msi-test/broken.exe ./packaging/windows/testdata/broken
    rest="${msi_version%.*}" last="${msi_version##*.}"
    build_msi "$rest.$((10#$last + 1))" dist/msi/meiscope-collector.exe dist/msi-test/next.msi
    build_msi "$rest.$((10#$last + 2))" dist/msi-test/broken.exe dist/msi-test/broken.msi
    ;;
  *)
    echo "usage: build.sh [msi | test-msis | version]" >&2
    exit 2
    ;;
esac
