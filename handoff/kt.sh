#!/bin/bash
# kt.sh NAME "KERNELS" CRATE PROGRAM ARGS: test program in VMs, all at once; log in target/NAME.KERNEL
cd "$(git rev-parse --show-toplevel)"; n=$1 ks=$2 c=$3 p=$4; shift 4
Z=$(awk -F'\t' -v c=$c -v p=$p '$1==c&&$2==p{print $4}' target/progs); export VMTEST_PARTIAL=1 VMTEST_TIMEOUT=${T:-600}
for k in $ks; do while [ $(jobs -rp | wc -l) -ge ${J:-3} ]; do wait -n; done; handoff/vk.sh $k $Z "$@" > target/$n.$k 2>&1 </dev/null & done; wait
for k in $ks; do echo "== $k"; grep -aE "FAILED|refuses|panicked|timed out|test result|skipped|packet filters:" target/$n.$k | sort | uniq -c| cut -c1-300; done
