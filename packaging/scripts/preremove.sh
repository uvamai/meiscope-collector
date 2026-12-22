#!/bin/sh
# Before the package is removed (deb: prerm; rpm: %preun).
# deb: $1 = remove (or upgrade, deconfigure). rpm: $1 = 0 on erase, 1 on upgrade.
#
# Removing the package must stop the collector: a process whose binary was
# deleted keeps running, enrolled and scanning, until the next reboot.
set -e

case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
[ -d /run/systemd/system ] || exit 0

systemctl disable --now meiscope-collector.service || true
if systemctl is-active --quiet meiscope-collector.service; then
	echo "meiscope-collector: the service is still running and could not be stopped." >&2
	echo "meiscope-collector: stop it before removing the package: systemctl stop meiscope-collector" >&2
	exit 1
fi
exit 0
