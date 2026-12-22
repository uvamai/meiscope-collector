#!/bin/sh
# After install or upgrade (deb: postinst; rpm: %post).
# deb: $1 = configure, $2 = the version upgraded from (empty on a first install).
# rpm: $1 = 1 on a first install, 2 on an upgrade.
set -e

[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload

upgrade=no
case "$1" in
configure) [ -n "$2" ] && upgrade=yes ;;
2) upgrade=yes ;;
esac

# A first install starts nothing: the collector has no identity until
# "meiscope-collector enrol" has run (docs/install.md). An upgrade restarts
# a running collector so that it runs the new binary.
if [ "$upgrade" = yes ]; then
	systemctl try-restart meiscope-collector.service ||
		echo "meiscope-collector: could not restart the service; run: systemctl restart meiscope-collector" >&2
fi
exit 0
