#!/bin/bash
# route.sh KERNELS: tools/vm-routing.sh with the whole program (stripped copies of frr and vtysh in target/kernels)
cd "$(git rev-parse --show-toplevel)"; export VMTEST_PARTIAL=1 VMTEST_TIMEOUT=${T:-420} VMTEST_EXTRA="/bin/bash target/kernels/frr target/kernels/vtysh"
for k; do while [ $(jobs -rp | wc -l) -ge ${J:-3} ]; do wait -n; done; r=target/kernels/$k; [ $k = full ] && r=~/vm/root; tools/vmtest.sh $r/boot/vmlinuz-$(ls $r/lib/modules) $r tools/vm-routing.sh > target/r.$k 2>&1 </dev/null & done; wait
for k; do echo "== $k"; tr -d '\r' < target/r.$k | grep -aE '^(ok|FAILED)|VMTEST-OK|error:'; done
