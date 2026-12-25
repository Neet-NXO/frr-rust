#!/bin/bash
# To be started with sweep.sh or vmtest.sh in a VM: one test again and again until it fails.
export FRR_TEST_SLOW=1 RUST_BACKTRACE=0
mkdir -p /etc /var/run; ip link set lo up
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do sys-ripd with_bfd --show-output > /tmp/o 2>&1 && echo "run $i ok" || { echo "run $i FAILED"; cat /tmp/o; break; }; done
