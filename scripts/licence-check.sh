#!/bin/sh
# The licence files are complete and agree with each other, they are in every
# package, and THIRD-PARTY-NOTICES is current. Run from the module root.
set -eu
id=LicenseRef-Meiscope-Collector-1.0
fail=0
err() {
  echo "licence-check: $*" >&2
  fail=1
}
# A blank: [..], <..> (not a link), ____ or a word that marks one.
for f in LICENSE NOTICE; do
  if grep -nE '\[[^]]*\]|<[^>h][^>]*>|__+|\.\.\.|TODO|TBD|XXX' "$f"; then err "$f has a blank to fill in"; fi
done
grep -q '^Meiscope Collector Licence, version 1.0$' LICENSE || err "LICENSE is not version 1.0"
grep -qE '^- Owner means [^ ]' LICENSE || err "LICENSE names no owner"
for f in deploy/Dockerfile packaging/nfpm.yaml api/collector.yaml api/proposed/*.yaml; do
  grep -v '^ *#' "$f" | grep -q "$id" || err "$f does not name $id"
done
# need FILE PATTERN: PATTERN is in FILE outside a comment.
need() {
  grep -vE '^ *#' "$1" | grep -qE -- "$2" || err "$1 does not ship $3"
}
for n in LICENSE NOTICE THIRD-PARTY-NOTICES; do
  need deploy/Dockerfile "^COPY ([A-Z-]+ )*$n ([A-Z-]+ )*/usr/share/doc/meiscope-collector/" "$n"
  need packaging/nfpm.yaml "^ *- src: $n\$" "$n"
  need .github/workflows/release.yml "run: cp ([A-Z-]+ )*$n ([A-Z-]+ )*release/" "$n"
done
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
sh scripts/gen-notices.sh -o "$tmp" >/dev/null || err "gen-notices.sh failed"
cmp -s "$tmp" THIRD-PARTY-NOTICES || err "THIRD-PARTY-NOTICES is stale: run task notices"
exit $fail
