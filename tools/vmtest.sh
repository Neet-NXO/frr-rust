#!/bin/bash
# Run test programs in a virtual machine with a distribution kernel, for hosts
# whose own kernel lacks VRF or IPv6. No KVM needed.
#
#   vmtest.sh KERNEL MODULE_ROOT PROGRAM [ARGS...]
#
# KERNEL is a vmlinuz; MODULE_ROOT contains lib/modules/VERSION. For example from
# the unpacked Ubuntu packages linux-image-*, linux-modules-* and
# linux-modules-extra-*. Needs qemu-system-x86, busybox-static, nftables, cpio, kmod and zstd.
#
# With VMTEST_FRR=/opt/frr, the daemons installed there from the FRR sources are
# available to the program at the same place.
set -euo pipefail
kernel=$1 modroot=$2 prog=$(realpath "$3"); shift 3
ver=$(ls "$modroot/lib/modules" | head -1)
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
root=$dir/root
mkdir -p "$root"/{bin,proc,sys,dev,tmp,run,etc,mods,var}; ln -s ../run "$root/var/run"
cp "$(command -v busybox)" "$root/bin/"
for b in mount cat sleep insmod poweroff mkdir ls ln chown chmod; do ln -s busybox "$root/bin/$b"; done
cp "$(command -v ip)" "$(command -v bridge)" "$(command -v nft)" "$prog" "$root/bin/"
# Not that of busybox, which prefers its own `ip`.
cp "$(command -v dash)" "$root/bin/sh"
for f in "$root"/bin/{sh,ip,bridge,nft} "$root/bin/$(basename "$prog")"; do
    ldd "$f" | grep -o '/[^ ]*' | while read -r l; do mkdir -p "$root$(dirname "$l")"; [ -e "$root$l" ] || cp -L "$l" "$root$l"; done || true
done
users=
if [ -n "${VMTEST_FRR:-}" ]; then
    mkdir -p "$root$VMTEST_FRR"/{bin,sbin,lib,share}
    cp "$VMTEST_FRR/bin/vtysh" "$root$VMTEST_FRR/bin/"
    for d in ${VMTEST_FRR_DAEMONS:-zebra mgmtd staticd pimd pim6d}; do cp "$VMTEST_FRR/sbin/$d" "$root$VMTEST_FRR/sbin/"; done
    cp -a "$VMTEST_FRR"/lib/*.so* "$VMTEST_FRR/lib/frr" "$root$VMTEST_FRR/lib/" 2>/dev/null || true
    [ ! -d "$VMTEST_FRR/share/yang" ] || cp -r "$VMTEST_FRR/share/yang" "$root$VMTEST_FRR/share/"
    find "$root$VMTEST_FRR" -type f \( -path '*bin/*' -o -name '*.so*' \) -exec strip --strip-debug {} + 2>/dev/null || true
    for f in "$root$VMTEST_FRR"/{bin,sbin}/* "$root$VMTEST_FRR"/lib/*.so; do
        ldd "$f" | grep -o '/[^ ]*' | grep -v "^$VMTEST_FRR" | while read -r l; do mkdir -p "$root$(dirname "$l")"; [ -e "$root$l" ] || cp -L "$l" "$root$l"; done || true
    done
    users='mkdir -p /var/run /var/lib/frr /var/tmp; chown 92:92 /var/lib/frr
echo "root:x:0:0::/:/bin/sh
frr:x:92:92::/:/bin/sh" >/etc/passwd
echo "root:x:0:
frr:x:92:
frrvty:x:85:" >/etc/group'
fi
n=100
for m in dummy veth vrf bonding 8021q macvlan bridge vxlan mpls_router mpls_iptunnel nft_meta_bridge nft_reject_bridge nft_limit nft_ct nft_fib_inet; do
    for f in $(modprobe -d "$modroot" -S "$ver" --show-depends $m | awk '$1=="insmod"{print $2}'); do
        b=$(basename "$f" .zst)
        ls "$root/mods" | grep -q -- "-$b\$" && continue
        n=$((n + 1))
        case $f in *.zst) zstd -qdc "$f" ;; *) cat "$f" ;; esac >"$root/mods/$n-$b"
    done
done
cat >"$root/init" <<EOF
#!/bin/sh
export PATH=/bin ZEBRA_TEST_ALL=1 FRR_TEST_ALL=1 FRR_PREFIX=${VMTEST_FRR:-/opt/frr} RUST_BACKTRACE=1 ZEBRA_TEST_SEED=${ZEBRA_TEST_SEED:-12345}
$users
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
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
