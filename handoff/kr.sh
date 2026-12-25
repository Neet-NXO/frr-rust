#!/bin/bash
# kr.sh NAME "KERNELS" CRATE PROGRAM ARGS: as kt.sh, but on the host's file system
cd "$(git rev-parse --show-toplevel)"; n=$1 ks=$2 c=$3 p=$4; shift 4
read -r d Z < <(awk -F'\t' -v c=$c -v p=$p '$1==c&&$2==p{print $3, $4}' target/progs); export VM_PARTIAL=1 VM_TIMEOUT=${T:-900}
for k in $ks; do while [ $(jobs -rp | wc -l) -ge ${J:-3} ]; do wait -n; done
r=$PWD/target/kernels/$k; [ $k = full ] && r=~/vm/root; KERNEL_ROOT=$r tools/vmroot.sh bash -c "cd $d; $Z $*" > target/$n.$k 2>&1 </dev/null & done; wait
for k in $ks; do echo "== $k"; grep -aE "FAILED|panicked|timed out|test result|skipped" target/$n.$k | sort | uniq -c| cut -c1-300; done
