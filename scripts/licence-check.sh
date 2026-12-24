#!/bin/sh
# The licence files are complete and agree with each other, and
# THIRD-PARTY-NOTICES is current. Run from the module root.
set -eu
id=LicenseRef-Meiscope-Collector-1.0
fail=0
err() { echo "licence-check: $*" >&2; fail=1; }
if grep -nE '\[[A-Z]' LICENSE; then err "LICENSE has a blank to fill in"; fi
grep -q '^Meiscope Collector Licence, version 1.0$' LICENSE || err "LICENSE is not version 1.0"
for f in deploy/Dockerfile packaging/nfpm.yaml api/collector.yaml; do
  grep -q "$id" "$f" || err "$f does not name $id"
done
for f in deploy/Dockerfile packaging/nfpm.yaml .github/workflows/release.yml; do
  grep -q 'THIRD-PARTY-NOTICES' "$f" || err "$f does not ship THIRD-PARTY-NOTICES"
done
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
sh scripts/gen-notices.sh -o "$tmp" >/dev/null
cmp -s "$tmp" THIRD-PARTY-NOTICES || err "THIRD-PARTY-NOTICES is stale: run task notices"
exit $fail
