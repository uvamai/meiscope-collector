#!/bin/sh
# Tests scripts/licence-check.sh on copies of this tree with one fault each.
# Usage, from the module root: sh scripts/licence-check.test.sh [script]
set -eu
script=${1:-scripts/licence-check.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/good"
git ls-files -co --exclude-standard | tar -cf - -T - | tar -xf - -C "$work/good"
cp "$script" "$work/good/scripts/licence-check.sh"
fails=0

# edit FILE SED-EXPRESSION: changes a file of the copy, and must change it.
edit() {
  sed -E "$2" "$work/t/$1" >"$work/new"
  if cmp -s "$work/new" "$work/t/$1"; then
    echo "FAIL the test does not change $1: $2"
    fails=$((fails + 1))
  fi
  cp "$work/new" "$work/t/$1"
}
# refuse NAME TEXT FILE SED-EXPRESSION: the check fails and says TEXT.
refuse() {
  rm -rf "$work/t"
  cp -R "$work/good" "$work/t"
  edit "$3" "$4"
  if out=$(cd "$work/t" && sh scripts/licence-check.sh 2>&1); then
    echo "FAIL $1: the check passes"
    fails=$((fails + 1))
  else
    case $out in
    *"$2"*) echo "ok   $1" ;;
    *)
      echo "FAIL $1: \"$2\" is not in: $out"
      fails=$((fails + 1))
      ;;
    esac
  fi
}

if out=$(cd "$work/good" && sh scripts/licence-check.sh 2>&1); then
  echo "ok   the tree as it is"
else
  echo "FAIL the tree as it is: $out"
  fails=$((fails + 1))
fi

for blank in '[name]' '<name>' '<host name>' '<https name>' '<http://>' '____' '...' '…' 'TODO' 'tbd'; do
  refuse "blank $blank in LICENSE" "LICENSE has a blank" LICENSE "s|^- Service means|- $blank means|"
  refuse "blank $blank in NOTICE" "NOTICE has a blank" NOTICE "s|^This product|$blank product|"
done
rm -rf "$work/t"
cp -R "$work/good" "$work/t"
edit NOTICE 's|^This product|See <https://example.com/a>. This product|'
if (cd "$work/t" && sh scripts/licence-check.sh --texts) >/dev/null 2>&1; then
  echo "ok   a link is not a blank"
else
  echo "FAIL a link is not a blank"
  fails=$((fails + 1))
fi

refuse "no owner" "LICENSE names no owner" LICENSE 's|^- Owner means .*|- Owner means .|'
refuse "owner of marks only" "LICENSE names no owner" LICENSE 's|^- Owner means .*|- Owner means -- .|'
refuse "owner line gone" "LICENSE names no owner" LICENSE '/^- Owner means/d'
refuse "copyright without a holder in NOTICE" "NOTICE does not say" NOTICE 's|^Copyright 2026 .*|Copyright 2026|'
refuse "another holder in NOTICE" "NOTICE does not say" NOTICE 's|^Copyright 2026 .*|Copyright 2026 Somebody Else|'
refuse "no copyright line in NOTICE" "NOTICE does not say" NOTICE '/^Copyright 2026/d'
refuse "another holder in LICENSE" "LICENSE does not say" LICENSE 's|^Copyright © 2026 [A-Z]+|Copyright © 2026 Somebody|'
refuse "another version" "LICENSE is not version 1.0" LICENSE '1s|1.0|1.1|'
refuse "another licence in the image" "deploy/Dockerfile does not name" deploy/Dockerfile 's|LicenseRef-Meiscope-Collector-1.0|MIT|'

copy='COPY LICENSE NOTICE THIRD-PARTY-NOTICES /usr/share/doc/meiscope-collector/'
refuse "licence files only in the build stage" "deploy/Dockerfile does not ship LICENSE" deploy/Dockerfile \
  "\\|^$copy|d;s|^WORKDIR /src|&\\
$copy|"
refuse "licence files in a comment" "deploy/Dockerfile does not ship NOTICE" deploy/Dockerfile "s|^$copy|# &|"
refuse "one file missing in the image" "deploy/Dockerfile does not ship NOTICE" deploy/Dockerfile 's|^COPY LICENSE NOTICE |COPY LICENSE |'
refuse "a longer file name in the image" "deploy/Dockerfile does not ship NOTICE" deploy/Dockerfile 's|^COPY LICENSE NOTICE |COPY LICENSE NOTICE-OLD |'
refuse "one file missing in the packages" "packaging/nfpm.yaml does not ship THIRD-PARTY-NOTICES" packaging/nfpm.yaml 's|src: THIRD-PARTY-NOTICES|src: README.md|'
refuse "wrong place in the packages" "packaging/nfpm.yaml does not ship LICENSE" packaging/nfpm.yaml 's|dst: .*/LICENSE$|dst: /tmp/LICENSE|'
refuse "one file missing in the release" "release.yml does not ship LICENSE" .github/workflows/release.yml 's|cp LICENSE NOTICE|cp NOTICE|'
refuse "old notices" "THIRD-PARTY-NOTICES is stale" THIRD-PARTY-NOTICES 's|Lucent Technologies Inc.|Somebody|'

[ "$fails" -eq 0 ] || {
  echo "$fails failed"
  exit 1
}
echo "all passed"
