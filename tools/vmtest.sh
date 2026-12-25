#!/bin/bash
# Run test programs in a virtual machine with a distribution kernel, for hosts
# whose own kernel lacks VRF or IPv6. No KVM needed.
#
#   vmtest.sh KERNEL MODULE_ROOT PROGRAM [ARGS...]
#
# VMTEST_PARTIAL=1: for older kernels; tests that need what they lack are skipped.
# FRR_TEST_LACKS is passed on. VMTEST_EXTRA: more programs to take along.
#
# KERNEL is a vmlinuz; MODULE_ROOT contains lib/modules/VERSION. For example from
# the unpacked Ubuntu packages linux-image-*, linux-modules-* and
# linux-modules-extra-*. Needs qemu-system-x86, busybox-static, nftables, cpio, kmod and zstd or xz.
set -euo pipefail
kernel=$1 modroot=$2 prog=$(realpath "$3"); shift 3
ver=$(ls "$modroot/lib/modules" | head -1)
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
root=$dir/root
mkdir -p "$root"/{bin,proc,sys,dev,tmp,run,etc,mods}
cp "$(command -v busybox)" "$root/bin/"
for b in sh rm cp mv tr touch cut wc timeout mount cat sleep insmod poweroff mkdir ls ln grep ping kill sed head uname sysctl tail sort uniq awk pgrep ps xargs env id test expr find; do ln -s busybox "$root/bin/$b"; done
cp "$(command -v ip)" "$(command -v bridge)" "$(command -v nft)" "$prog" ${VMTEST_EXTRA:-} "$root/bin/"
# That of busybox cannot do all that is needed.
if p=$(command -v ping); then rm "$root/bin/ping"; cp "$p" "$root/bin/"; fi
for f in "$root"/bin/{ip,bridge,nft,ping} "$root/bin/$(basename "$prog")" $(for x in ${VMTEST_EXTRA:-}; do echo "$root/bin/$(basename "$x")"; done); do
    (ldd "$f" || true) 2>/dev/null | (grep -o '/[^ ]*' || true) | while read -r l; do mkdir -p "$root$(dirname "$l")"; [ -e "$root$l" ] || cp -L "$l" "$root$l"; done
done
# For the tests of NHRP. The older variant needs nothing that old kernels lack.
ipt=$(command -v iptables-legacy || command -v iptables || true) xt=$(find /usr/lib -name libxt_NFLOG.so -printf '%h\n' -quit)
if [ -n "$ipt" ] && [ -n "$xt" ]; then
    cp "$ipt" "$root/bin/iptables"
    mkdir -p "$root$xt"; cp "$xt"/lib{xt_NFLOG,xt_hashlimit,xt_standard}.so "$root$xt/"
    for l in $(ldd "$ipt" "$xt/libxt_hashlimit.so" | grep -o '/[^ :]*' | sort -u); do [ -e "$root$l" ] || { mkdir -p "$root$(dirname "$l")"; cp -L "$l" "$root$l"; }; done
fi
# A module without its compression: Ubuntu has .ko.zst, Debian .ko.xz.
ko() { case $1 in *.zst) zstd -qdc "$1" ;; *.xz) xz -dc "$1" ;; *) cat "$1" ;; esac; }
n=100
# Nobody loads modules there when they are needed. What nftables needs for sets, for
# example, has had several names.
for m in dummy veth vrf bonding 8021q macvlan bridge vxlan mpls_router mpls_iptunnel nft_counter nft_log nft_reject_inet nft_meta_bridge nft_reject_bridge nft_limit nft_ct nft_fib_inet \
    nf_tables_ipv4 nf_tables_ipv6 nf_tables_inet nf_tables_bridge nf_tables_set nft_set_hash nft_set_rbtree nft_set_bitmap nft_hash nft_rbtree nft_meta nft_exthdr \
    nft_chain_route_ipv4 nft_chain_route_ipv6 \
    ip_gre ip6_gre iptable_filter iptable_mangle nft_compat nfnetlink_log nf_log_ipv4 xt_NFLOG xt_hashlimit; do
    for f in $(modprobe -d "$modroot" -S "$ver" --show-depends $m | awk '$1=="insmod"{print $2}'); do
        b=$(basename "$f"); b=${b%.ko*}.ko
        ls "$root/mods" | grep -q -- "-$b\$" && continue
        n=$((n + 1))
        ko "$f" >"$root/mods/$n-$b"
    done
done
# The applets of busybox would take precedence in its shell.
[ ! -e "$root/bin/bash" ] || ln -sf bash "$root/bin/sh"
cat >"$root/init" <<EOF
#!/bin/sh
export PATH=/bin $([ -n "${VMTEST_PARTIAL:-}" ] || echo ZEBRA_TEST_ALL=1) FRR_TEST_LACKS=${FRR_TEST_LACKS:-} RUST_BACKTRACE=1 ZEBRA_TEST_SEED=${ZEBRA_TEST_SEED:-12345} ${ZEBRA_TEST_IPC:+ZEBRA_TEST_IPC=1}
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /run/netns /var; ln -s /run /var/run
ln -s /proc/self/fd/0 /dev/stdin
for m in /mods/*; do insmod \$m; done
$(basename "$prog") $(printf '%q ' "$@") && echo VMTEST-OK
poweroff -f
EOF
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) >"$dir/initrd"
timeout "${VMTEST_TIMEOUT:-300}" qemu-system-x86_64 -accel kvm -accel tcg,thread=multi -cpu max -smp 4 -m "${VMTEST_MEM:-2048}" \
    -kernel "$kernel" -initrd "$dir/initrd" -append "console=ttyS0 quiet panic=-1" \
    -nographic -no-reboot -net none | tee "$dir/log"
grep -q VMTEST-OK "$dir/log"
