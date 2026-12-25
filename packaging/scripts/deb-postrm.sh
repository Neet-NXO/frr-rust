#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
if [ "$1" = purge ] && command -v deb-systemd-helper >/dev/null; then deb-systemd-helper purge frr.service >/dev/null || true; fi
