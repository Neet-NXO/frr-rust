# $1: how many there will be. The package frr, which this one takes the place of, is
# removed after this, and takes its configuration along: keep a copy.
d=/var/lib/rpm-state/frr-rust
rm -rf $d
mkdir -p -m 700 $d
if [ "$1" -eq 1 ]; then
	touch $d/first
	if [ -f /etc/frr/frr.conf ]; then cp -p /etc/frr/frr.conf $d/frr.conf || exit 1; fi
fi
exit 0
