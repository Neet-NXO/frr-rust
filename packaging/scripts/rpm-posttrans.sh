# Only now: the scripts of the package frr, which stop its service, come after %post.
d=/var/lib/rpm-state/frr-rust
if [ -f $d/frr.conf ] && [ ! -e /etc/frr/frr.conf ]; then
	cp $d/frr.conf /etc/frr/frr.conf
	chmod 600 /etc/frr/frr.conf
	if command -v restorecon >/dev/null 2>&1; then restorecon /etc/frr/frr.conf || :; fi
fi
if [ -e $d/first ]; then /usr/lib/frr/setup install; else /usr/lib/frr/setup upgrade; fi
rm -rf $d
exit 0
