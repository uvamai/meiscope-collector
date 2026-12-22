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
# The printed state decides, not the exit code: in a chroot or in offline
# mode "systemctl is-active" does nothing, prints nothing and exits 0.
case "$(systemctl is-active meiscope-collector.service 2>/dev/null || true)" in
active | activating | reloading | deactivating)
	echo "meiscope-collector: the service is still running and could not be stopped." >&2
	echo "meiscope-collector: stop it before removing the package: systemctl stop meiscope-collector" >&2
	exit 1
	;;
esac
exit 0
