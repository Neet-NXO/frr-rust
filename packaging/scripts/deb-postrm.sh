#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
# The service has the same name as that of FRR, which can be back by now.
if [ "$1" = purge ] && command -v deb-systemd-helper >/dev/null &&
	[ ! -e /lib/systemd/system/frr.service ] && [ ! -e /usr/lib/systemd/system/frr.service ]; then
	deb-systemd-helper purge frr.service >/dev/null || true
fi
