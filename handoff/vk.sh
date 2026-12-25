#!/bin/bash
# vk.sh KERNEL PROGRAM ARGS: run in a VM with one of target/kernels
W=$(git rev-parse --show-toplevel); K=$W/target/kernels/$1; shift; V=$(ls $K/lib/modules)
cd $W; exec tools/vmtest.sh $K/boot/vmlinuz-$V $K "$@"
