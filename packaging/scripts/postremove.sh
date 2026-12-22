#!/bin/sh
# After the package is removed (deb: postrm; rpm: %postun).
# deb: $1 = remove, purge (or upgrade, ...). rpm: $1 = 0 on erase, 1 on upgrade.
set -e

state=/var/lib/private/meiscope-collector
link=/var/lib/meiscope-collector

case "$1" in
purge)
	# The collector's identity (its private key and certificate). Revoke or
	# retire the collector in the Meiscope portal as well: deleting the key
	# here does not tell the core.
	rm -rf "$state"
	if [ -L "$link" ] || [ -d "$link" ]; then
		rm -rf "$link"
	fi
	rmdir /etc/meiscope-collector 2>/dev/null || true
	;;
remove | 0)
	if [ -e "$state" ] || [ -e "$link" ]; then
		echo "meiscope-collector: the collector's identity (private key) is still in $state." >&2
		echo "meiscope-collector: revoke or retire the collector in the Meiscope portal, then delete that directory" >&2
		echo "meiscope-collector: (deb: apt-get purge meiscope-collector does it)." >&2
	fi
	;;
esac

case "$1" in
remove | purge | 0)
	if [ -d /run/systemd/system ]; then
		systemctl daemon-reload || true
	fi
	;;
esac
exit 0
