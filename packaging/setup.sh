#!/bin/sh
# /usr/lib/frr/setup: what packages and install.sh do besides copying files.
#
#   setup install    group, whoever installs into the group, and start the service
#   setup upgrade    restart the service if it runs; routes stay in the kernel
#   setup remove     stop the service; routes, configuration and state are kept
set -u

have() { command -v "$1" >/dev/null 2>&1; }
# Even if that is no program of getent's: Alpine has it in another package.
in_db() {
	if have getent; then getent "$1" "$2"; else grep "^$2:" "/etc/$1"; fi
}

group() {
	in_db group frrvty >/dev/null && return
	if have groupadd; then groupadd -r frrvty; else addgroup -S frrvty; fi
}

# Whoever installs may use vtysh, without any further step. Not at an upgrade: who has
# been taken out of the group since stays out.
user() {
	u=${SUDO_USER:-${DOAS_USER:-}}
	if [ -z "$u" ] && [ -n "${PKEXEC_UID:-}" ]; then
		u=$(getent passwd "$PKEXEC_UID" | cut -d: -f1)
	fi
	if [ -z "$u" ]; then
		# With `su`: who has logged in.
		u=$(logname 2>/dev/null || true)
	fi
	# root needs no group.
	if [ -z "$u" ] || [ "$u" = root ] || ! in_db passwd "$u" >/dev/null; then return; fi
	if have usermod; then usermod -a -G frrvty "$u"; else addgroup "$u" frrvty; fi
	if [ $? = 0 ]; then
		echo "frr-rust: $u may use vtysh now."
	else
		echo "frr-rust: cannot add $u to the group frrvty; vtysh is for root only." >&2
	fi
}

# systemd runs, not only is it installed: this can be the making of an image.
systemd() { [ -d /run/systemd/system ]; }
openrc() { have rc-service && [ -e /run/openrc/softlevel ]; }
# On Debian the administrator can have a say in it.
service() {
	if have deb-systemd-invoke; then deb-systemd-invoke "$1" frr.service; else systemctl "$1" frr.service; fi
}

case "${1:-}" in
install)
	group
	user
	if have deb-systemd-helper; then
		# The package frr can have left it masked.
		deb-systemd-helper unmask frr.service >/dev/null || true
		deb-systemd-helper enable frr.service >/dev/null || true
	elif have systemctl; then
		systemctl enable frr.service || true
	elif have rc-update; then
		rc-update add frr default || true
	fi
	if systemd; then
		systemctl daemon-reload || true
		# It can still be the one of the package frr.
		service restart || echo "frr-rust: it did not start; see journalctl -u frr" >&2
	elif openrc; then
		rc-service frr restart || true
	fi
	;;
upgrade)
	group
	if systemd; then
		systemctl daemon-reload || true
		if systemctl -q is-active frr.service; then service restart || true; fi
	elif openrc && rc-service -q frr status; then
		rc-service frr restart || true
	fi
	;;
remove)
	if systemd; then service stop || true; fi
	if have deb-systemd-helper; then
		:
	elif have systemctl; then
		systemctl disable frr.service || true
	elif have rc-update; then
		if openrc; then rc-service frr stop || true; fi
		rc-update del frr default || true
	fi
	;;
*)
	echo "usage: $0 install|upgrade|remove" >&2
	exit 2
	;;
esac
exit 0
