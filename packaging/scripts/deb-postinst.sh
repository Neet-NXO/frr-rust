#!/bin/sh
set -e
if [ "$1" = configure ]; then
	if [ -z "$2" ]; then /usr/lib/frr/setup install; else /usr/lib/frr/setup upgrade; fi
fi
