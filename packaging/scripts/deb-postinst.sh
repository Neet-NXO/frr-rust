#!/bin/sh
set -e
if [ "$1" = configure ]; then
	if [ -z "$2" ] || [ -e /var/lib/frr/.first ]; then /usr/lib/frr/setup install; else /usr/lib/frr/setup upgrade; fi
	rm -f /var/lib/frr/.first
fi
