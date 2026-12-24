#!/bin/sh
# The licence files are complete and agree with each other, they are in every
# package, and THIRD-PARTY-NOTICES is current. Run from the module root;
# --texts leaves out the last check, which needs Go.
set -eu
id=LicenseRef-Meiscope-Collector-1.0
doc=/usr/share/doc/meiscope-collector
fail=0
err() {
  echo "licence-check: $*" >&2
  fail=1
}
# A blank: [..], <..> (a link in <> is none), ____, dots or a word that marks one.
for f in LICENSE NOTICE; do
  if sed -E 's|<https?://[^<> ]+>||g' "$f" | grep -niE '\[[^]]*\]|<[^>]*>|__+|\.\.\.|…|TODO|TBD|XXX'; then
    err "$f has a blank to fill in"
  fi
done
[ "$(sed -n 1p LICENSE)" = "Meiscope Collector Licence, version 1.0" ] || err "LICENSE is not version 1.0"
# The owner in the licence is the holder in both copyright lines.
owner=$(sed -nE 's/^- Owner means (.*[[:alnum:]].*)\.$/\1/p' LICENSE)
if [ -z "$owner" ]; then
  err "LICENSE names no owner"
else
  sed -nE 's/^Copyright © 20[0-9]{2}(-20[0-9]{2})? (.*)\. All rights reserved.*/\2/p' LICENSE | grep -qxF -- "$owner" ||
    err "LICENSE does not say \"Copyright © YEAR $owner. All rights reserved\""
  sed -nE 's/^Copyright 20[0-9]{2}(-20[0-9]{2})? (.*)/\2/p' NOTICE | grep -qxF -- "$owner" ||
    err "NOTICE does not say \"Copyright YEAR $owner\""
fi
for f in deploy/Dockerfile packaging/nfpm.yaml api/collector.yaml api/proposed/*.yaml; do
  grep -v '^ *#' "$f" | grep -qF "$id" || err "$f does not name $id"
done
# Only the last stage of the Dockerfile is the image. CI also compares the
# files in the built image (pr.yml, build).
image=$(awk 'toupper($1) == "FROM" { text = "" } { text = text $0 "\n" } END { printf "%s", text }' deploy/Dockerfile)
# Each source of the packages with its place: "src dst".
packages=$(awk '$1 == "-" && $2 == "src:" { src = $3 } $1 == "dst:" { print src, $2; src = "" }' packaging/nfpm.yaml)
for n in LICENSE NOTICE THIRD-PARTY-NOTICES; do
  printf '%s\n' "$image" | grep -qE "^COPY ([A-Z-]+ )*$n ([A-Z-]+ )*$doc/\$" || err "deploy/Dockerfile does not ship $n"
  printf '%s\n' "$packages" | grep -qxF "$n $doc/$n" || err "packaging/nfpm.yaml does not ship $n"
  grep -qE "^ *run: cp ([A-Z-]+ )*$n ([A-Z-]+ )*release/\$" .github/workflows/release.yml || err "release.yml does not ship $n"
done
[ "$fail" -eq 0 ] || exit 1
[ "${1:-}" != --texts ] || exit 0

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# The same command as task notices.
go run ./scripts/gennotices -o "$tmp" -targets linux/amd64,linux/arm64,windows/amd64 ./cmd/meiscope-collector >/dev/null || {
  err "the notices cannot be generated"
  exit 1
}
cmp -s "$tmp" THIRD-PARTY-NOTICES || err "THIRD-PARTY-NOTICES is stale: run task notices"
exit $fail
