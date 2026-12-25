#!/bin/sh
# Installed again after its removal, it has to run too. The postinst cannot tell that from
# an upgrade: both times it gets the version of before.
set -e
if [ "$1" = install ]; then mkdir -p /var/lib/frr && : >/var/lib/frr/.first; fi
