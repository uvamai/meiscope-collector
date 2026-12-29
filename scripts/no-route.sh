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
    exec sandbox-exec -f test/no-route.sb go test -count=1 ./pkg/probe/
    ;;
  Linux)
    exec unshare -n sh -c 'ip link set lo up && exec go test -count=1 ./pkg/probe/'
    ;;
  *)
    echo "no-route barrier: no support for $(uname -s)" >&2
    exit 1
    ;;
esac
