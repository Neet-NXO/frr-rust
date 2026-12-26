#!/bin/sh
# Install, use, upgrade and remove a package, for real. As root in a container of the
# distribution, which is not the same afterwards. test-all.sh calls it:
#
#   test.sh /dist [/dist2 [tar]]
#
# The second directory has the packages to upgrade to: RELEASE=2 DIST=dist2 package.sh.
# With `tar` as the third argument the archive is tested instead of the package. The
# service is tested as well if systemd runs in the container; otherwise the program is
# started directly.
set -eu
new=$1
next=${2:-$1}
[ "${3:-}" = tar ] && kind=tar || kind=
. /etc/os-release
echo "==== $PRETTY_NAME ${kind:+(archive)}, $(uname -r), PID 1: $(cat /proc/1/comm)"
fail() { echo "FAILED: $*" >&2; [ ! -f /tmp/frr.log ] || tail -20 /tmp/frr.log >&2; exit 1; }
ok() { echo "ok: $*"; }
cpu=$(uname -m)
booted() { [ -d /run/systemd/system ]; }

# ---- what differs ----

if [ -z "$kind" ]; then
	if command -v apt-get; then kind=deb; elif command -v pacman; then kind=arch; elif command -v apk; then kind=apk; else kind=rpm; fi >/dev/null
fi
case $kind in
deb) f="frr-rust_*_$(dpkg --print-architecture).deb" ;;
rpm) f="frr-rust-*.$cpu.rpm" ;;
arch) f="frr-rust-*-$cpu.pkg.tar.zst" ;;
apk) f="frr-rust_*_$cpu.apk" ;;
tar) if [ "$ID" = alpine ]; then f="frr-rust-*-$cpu-musl.tar.gz"; else f="frr-rust-*-$cpu-glibc2.17.tar.gz"; fi ;;
esac
# With what they need, from the network unless it is there.
put() {
	p=$(ls "$1"/$f)
	case $kind in
	deb)
		[ -n "${OFFLINE:-}" ] || apt-get update -q >/dev/null
		SUDO_USER=admin DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends "$p"
		;;
	rpm)
		if command -v zypper >/dev/null; then
			SUDO_USER=admin zypper -n ${OFFLINE:+--no-refresh} install --allow-unsigned-rpm "$p"
		elif command -v dnf >/dev/null; then
			SUDO_USER=admin dnf -y ${OFFLINE:+-C} --setopt=install_weak_deps=0 install "$p"
		else
			# CentOS 7 has moved to the archive.
			sed -i 's/^mirrorlist/#&/; s,^#* *baseurl=http://mirror.centos.org,baseurl=http://vault.centos.org,' /etc/yum.repos.d/CentOS-Base.repo
			SUDO_USER=admin yum -y ${OFFLINE:+-C} install "$p"
		fi
		;;
	arch) if [ -n "${OFFLINE:-}" ]; then SUDO_USER=admin pacman -U --noconfirm "$p"; else pacman -Sy >/dev/null; SUDO_USER=admin pacman -U --noconfirm "$p"; fi ;;
	apk) SUDO_USER=admin apk add --allow-untrusted "$p" ;;
	tar)
		rm -rf /tmp/unpacked && mkdir /tmp/unpacked && tar -xzf "$p" -C /tmp/unpacked
		SUDO_USER=admin /tmp/unpacked/*/install.sh
		;;
	esac >/tmp/put.log 2>&1 || { cat /tmp/put.log; fail "installing $p"; }
	grep '^frr-rust:' /tmp/put.log || true
}
drop() {
	case $kind in
	deb) apt-get remove -yq frr-rust ;;
	rpm) rpm -e frr-rust ;;
	arch) pacman -R --noconfirm frr-rust ;;
	apk) apk del frr-rust ;;
	tar) /tmp/unpacked/*/install.sh --remove ;;
	esac >/tmp/drop.log 2>&1 || { cat /tmp/drop.log; fail "removing"; }
}
if [ "$ID" = alpine ]; then
	if [ "$kind" = tar ]; then apk add -q shadow-login kmod nftables; fi
	person() { adduser -D "$1"; }
	leave() { delgroup "$1" "$2"; }
else
	person() { useradd -m "$1"; }
	leave() { gpasswd -d "$1" "$2" >/dev/null; }
fi

# ---- the program ----

net=
# Not in the network of the container, which can be that of the machine.
start() {
	if booted; then return; fi
	mkdir -p /run/frr
	if [ -z "$net" ]; then
		# Kept by a process: unshare of CentOS 7 cannot give it a name.
		unshare --net sleep 100000 &
		net=/proc/$!/ns/net
		while [ "$(readlink $net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.1; done
		nsenter --net=$net sh -c 'command -v ip >/dev/null && ip link set lo up || true'
	fi
	nsenter --net=$net /usr/sbin/frr -f /etc/frr/frr.conf -r >>/tmp/frr.log 2>&1 &
	pid=$!
}
stop() {
	if booted; then return; fi
	kill $pid
	wait $pid || fail "ended with $?"
}
in_net() { if booted; then "$@"; else nsenter --net=$net "$@"; fi; }
ready() {
	for i in $(seq 60); do
		vtysh -c 'show version' >/dev/null 2>&1 && return
		sleep 0.5
	done
	fail "no answer on the command line"
}
# With the groups of a session from before the installation. No setpriv: old ones cannot.
as() {
	u=$1
	shift
	case $ID in
	# There with the new groups.
	alpine)
		c=
		for a; do c="$c '$a'"; done
		su -s /bin/sh "$u" -c "$c"
		;;
	*) if setpriv --help 2>&1 | grep -q -- --clear-groups; then setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; else chroot --userspec="$u:$u" --groups="$(id -g "$u")" / "$@"; fi ;;
	esac
}
kernel_has() { in_net cat /proc/net/route | awk '{ print $2 }' | grep -q "^$1\$"; }

# ---- the test ----

person admin
person visitor
put "$new"
# apk does not tell its scripts who installs.
[ $kind != apk ] || addgroup admin frrvty
id -nG admin | grep -qw frrvty || fail "admin is not in the group"
[ -d /etc/frr ] && [ -d /var/lib/frr ] && [ -x /usr/lib/frr/ospfclient ] || fail "files are missing"
ok installed

start
ready
if booted; then
	[ "$(systemctl is-enabled frr)" = enabled ] || fail "not enabled"
	[ "$(systemctl show -p NRestarts -p SubState frr | sed -n 's/^SubState=//p')" = running ] || fail "service: $(systemctl status frr)"
	ok "service"
fi
as admin vtysh -c 'show version' || fail "admin may not use vtysh"
if as visitor vtysh -c 'show version' >/dev/null 2>&1; then fail "visitor may use vtysh"; fi
ok "who may use vtysh"
as admin vtysh -c 'show modules' | grep -c running
as admin vtysh -c 'configure terminal' -c 'hostname box' -c 'interface d0' -c 'type veth peer d1' -c 'ip address 192.0.2.1/24' -c 'no shutdown' -c exit \
	-c 'interface d1' -c 'no shutdown' -c exit -c 'ip route 10.9.0.0/16 192.0.2.7' -c 'router bgp 65001' -c 'network 10.9.0.0/16' -c end -c write | grep saved || fail "configuration"
for i in $(seq 20); do kernel_has 0000090A && break; sleep 0.5; done
kernel_has 0000090A || { vtysh -c 'show ip route' -c 'show interface brief'; fail "no route in the kernel"; }
vtysh -c 'show ip bgp' | grep -q 10.9.0.0/16 || fail "not in BGP"
ok "configuration and routes"
/usr/sbin/frr -C -f /etc/frr/frr.conf || fail "check"
version=$(ls "$new" | sed -n 's/^frr-rust-\(.*\)-linux-.*/\1/p' | head -1)
/usr/sbin/frr --version | grep -qF "frr-rust $version (" || fail "$(/usr/sbin/frr --version)"

# The processes stay: they have the same program. Nobody is brought back into the group.
leave admin frrvty
processes() { vtysh -c 'show upgrade' | awk '/^Process/ { on = 1; next } on { print $1, $2 }'; }
before=$(processes)
[ "$(echo "$before" | grep -c '^bgp ')" = 1 ] || fail "show upgrade: $(vtysh -c 'show upgrade')"
put "$next"
kernel_has 0000090A || fail "the upgrade lost the route"
id -nG admin | grep -qw frrvty && fail "the upgrade brought admin back"
[ "$(processes)" = "$before" ] || fail "other processes after the upgrade: $before; $(processes)"
# Now all of them are replaced, but the main process is the same.
main=${pid:-}
if booted; then main=$(systemctl show -p MainPID frr | cut -d = -f 2); fi
(while kernel_has 0000090A; do sleep 0.1 || sleep 1; done; echo lost >/tmp/lost) &
watch=$!
in_net /usr/sbin/frr upgrade --all || fail "upgrade of all processes"
kill $watch 2>/dev/null || true
[ ! -e /tmp/lost ] || fail "the route was gone for a while"
! processes | grep -qxF "$(echo "$before" | grep '^bgp ')" || fail "bgp has not been replaced"
kill -0 "$main" && vtysh -c 'show ip bgp' | grep -q 10.9.0.0/16 || fail "not in BGP after the upgrade"
if booted; then [ "$(systemctl show -p MainPID frr)" = "MainPID=$main" ] && systemctl -q is-active frr || fail "the service has been restarted"; fi
ok "all processes replaced, one after the other"
vtysh -c 'show running-config' | grep -q '^ip route 10.9.0.0/16 192.0.2.7' || fail "configuration lost"
ok upgraded

if booted && command -v frr-upgrade >/dev/null; then
	rm -rf /tmp/release && mkdir /tmp/release && cp "$next"/$f /tmp/release
	(cd /tmp/release && sha256sum -- * >SHA256SUMS)
	# Whoever has the lock and does not install anything is no reason to leave the old program.
	echo "$$ $(awk '{ print $22 }' /proc/$$/stat)" >/run/frr-upgrade.pid
	frr-upgrade --from /tmp/release >/tmp/upgrade.log && fail "two upgrades at once"
	grep -q 'is going on, by process' /tmp/upgrade.log || fail "$(cat /tmp/upgrade.log)"
	/usr/lib/frr/setup upgrade | grep -q 'this is the program that runs' || fail "the scripts of the package do nothing"
	: >/run/frr-upgrade.pid
	# The same version once more is another build, whose files replace those that are there.
	rm /usr/lib/frr/ospfclient
	frr-upgrade --force --from /tmp/release >/tmp/upgrade.log || fail "frr-upgrade: $(cat /tmp/upgrade.log)"
	[ "$(systemctl show -p MainPID frr)" = "MainPID=$main" ] && kernel_has 0000090A || fail "frr-upgrade has restarted the service"
	[ -x /usr/lib/frr/ospfclient ] || fail "frr-upgrade --force has not replaced the package"
	ls /var/backups/frr-rust/packages/$f >/dev/null || fail "the package is not kept"
	ok "frr-upgrade"
fi

if booted; then
	systemctl reload frr
	systemctl kill --signal=KILL --kill-who=main frr 2>/dev/null || systemctl kill --signal=KILL --kill-whom=main frr
	sleep 2
	ready
	ok "reload, and restart after a crash"
fi
booted || stop
drop
[ -s /etc/frr/frr.conf ] || fail "configuration removed"
[ ! -e /usr/sbin/frr ] && [ ! -e /usr/bin/vtysh ] || fail "programs left"
kernel_has 0000090A || fail "removal took the route"
if booted; then systemctl is-active frr >/dev/null && fail "still running"; fi
ok removed
if booted; then
	put "$new"
	ready
	ok "installed again, it runs again"
fi
echo "==== passed: $PRETTY_NAME"
