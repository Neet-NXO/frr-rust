#!/bin/bash
# st.sh: the state of a sweep, one line for each kernel
cd "$(git rev-parse --show-toplevel)"
for k in el7 d316 u41 d49 el8 d419 d510; do [ -e target/w.$k ] || continue; echo "== $k $(sed 's/\x1b\[[0-9;]*m//g' target/w.$k | tr -d '\r' | awk '/^#####/{n=$2} /^test result/{printf "%s %s/%s %s  ", n, $4, $4+$6, $NF} /\.\.\. FAILED/{printf "[%s!] ", $2} /VMTEST-OK/{print "OK"} END{print "| last", n}')"; done
