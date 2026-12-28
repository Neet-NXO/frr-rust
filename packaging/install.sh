#!/bin/sh
# For distributions without a package. In the unpacked archive:
#
#   sudo ./install.sh            install, or upgrade
#   sudo ./install.sh --remove   remove; configuration, state and routes stay
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "this needs root: sudo $0 $*" >&2; exit 1; }
list=/usr/lib/frr/files

case "${1:-}" in
--remove)
	[ -f $list ] || { echo "not installed by this script" >&2; exit 1; }
	/usr/lib/frr/setup remove
	while read -r f; do rm -f "$f"; done <$list
	rm -f $list
	rmdir /usr/lib/frr /usr/share/doc/frr-rust 2>/dev/null || true
	if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
	exit 0
	;;
"") ;;
*) sed -n '2,5s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac

# Two programs of these names cannot be told apart. $list.new: this has been broken off.
if [ ! -f $list ] && [ ! -f $list.new ] && { [ -e /usr/sbin/frr ] || command -v vtysh >/dev/null; }; then
	echo "there is an FRR already: remove its package first (its configuration can stay)" >&2
	exit 1
fi
for p in nft modprobe sg; do
	command -v $p >/dev/null || echo "note: $p is missing; see the README for what needs it" >&2
done
how=install
[ -f $list ] && how=upgrade

mkdir -p /etc/frr /var/lib/frr
put() { # MODE FILE PLACE
	mkdir -p "$(dirname "$3")"
	# Running programs keep the old file.
	cp "$2" "$3.new"
	chmod "$1" "$3.new"
	mv -f "$3.new" "$3"
	echo "$3" >>$list.new
}
mkdir -p /usr/lib/frr
: >$list.new
put 755 frr /usr/sbin/frr
put 755 vtysh /usr/bin/vtysh
put 755 ospfclient /usr/lib/frr/ospfclient
put 755 setup.sh /usr/lib/frr/setup
for f in README.md copyright LICENSE GPL-3.0.txt third-party-licenses.txt; do put 644 $f /usr/share/doc/frr-rust/$f; done
if command -v systemctl >/dev/null; then
	put 644 frr.service /etc/systemd/system/frr.service
	put 644 networkd.conf /etc/systemd/networkd.conf.d/50-frr.conf
elif command -v openrc-run >/dev/null; then
	put 755 frr.openrc /etc/init.d/frr
else
	echo "no systemd or OpenRC: have your init run \`/usr/sbin/frr -f /etc/frr/frr.conf -r\`" >&2
fi
mv $list.new $list
if [ $how = install ] && [ -e /etc/frr/frr.conf ]; then
	echo "note: if /etc/frr/frr.conf is from FRR, some defaults that it does not show are different here:" >&2
	echo "      see \"Differences in behavior\" in the README for the statements to add" >&2
fi
/usr/lib/frr/setup $how
