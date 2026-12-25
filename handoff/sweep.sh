#!/bin/bash
# sweep.sh "KERNELS" ["CRATES"]: system tests in VMs with an initramfs; logs in target/w.KERNEL
cd "$(git rev-parse --show-toplevel)"; mkdir -p target/vmbin
extra=/bin/bash
while IFS=$'\t' read -r c n d f; do
    [[ $n =~ ^(system|sessions)$ ]] || continue; [ $c != frr ] || continue
    [ -z "${2:-}" ] || [[ " $2 " == *" $c "* ]] || continue
    b=target/vmbin/sys-$c-$n; [ $b -nt $f ] || strip -o $b $f; extra+=" $b"
done < target/progs
export VMTEST_PARTIAL=1 VMTEST_TIMEOUT=${T:-3000} VMTEST_MEM=3072 VMTEST_EXTRA="$extra"
cat > target/runall.sh <<'R'
#!/bin/bash
export FRR_TEST_SLOW=1 RUST_BACKTRACE=0
mkdir -p /etc /var/run; ip link set lo up; echo 0 >/proc/sys/kernel/printk
r=0
for b in /bin/sys-*; do echo "##### ${b#/bin/sys-}"; $b --test-threads=2 --show-output "$@" || r=1; done
exit $r
R
chmod +x target/runall.sh
for k in $1; do
    while [ $(jobs -rp | wc -l) -ge ${J:-3} ]; do wait -n; done
    r=target/kernels/$k; [ $k = full ] && r=~/vm/root; v=$(ls $r/lib/modules)
    tools/vmtest.sh $r/boot/vmlinuz-$v $r target/runall.sh ${F:-} >target/${L:-w}.$k 2>&1 </dev/null &
done
wait
for k in $1; do echo "== $k"; sed 's/\x1b\[[0-9;]*m//g' target/${L:-w}.$k | grep -aE "^#####|test result|\.\.\. FAILED|VMTEST-OK" | cut -c1-120; done
