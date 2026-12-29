#!/bin/sh
# Run the probe test packages in a sandbox with no route out, so a probe test
# that dials a non-loopback address fails the run. The barrier is:
#   - macOS: sandbox-exec with test/no-route.sb (loopback only);
#   - Linux: unshare -n, a network namespace whose loopback is brought up and
#     that has no other interface.
# MEISCOPE_NO_ROUTE=1 turns on the canary test that dials a non-loopback
# address and must fail.
set -eu
export MEISCOPE_NO_ROUTE=1

case "$(uname -s)" in
  Darwin)
    GO_BIN="$(command -v go)"
    exec sandbox-exec -f test/no-route.sb "$GO_BIN" test -count=1 ./pkg/probe/
    ;;
  Linux)
    # unshare needs CAP_SYS_ADMIN: on CI runners that means sudo. -E keeps the
    # Go environment; the inner shell reuses this go binary by full path.
    GO_BIN="$(command -v go)"
    exec sudo -E unshare -n sh -c "ip link set lo up && exec \"$GO_BIN\" test -count=1 ./pkg/probe/"
    ;;
  *)
    echo "no-route barrier: no support for $(uname -s)" >&2
    exit 1
    ;;
esac
