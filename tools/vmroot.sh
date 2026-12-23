#!/bin/bash
# Run a command on this host's file system but under a distribution kernel, for
# tests that need IPv6, VRF or MPLS where the host's kernel lacks them. Changes
# to files are lost at the end. No KVM needed.
#
#   vmroot.sh COMMAND...
#
# KERNEL_ROOT (default ~/vm/root) holds the unpacked Ubuntu packages linux-image-*,
# linux-modules-* and linux-modules-extra-*. Needs qemu-system-x86, busybox-static,
# cpio, kmod and zstd. VM_TIMEOUT: seconds (default 600).
set -euo pipefail
kr=$(realpath "${KERNEL_ROOT:-$HOME/vm/root}")
ver=$(ls "$kr/lib/modules" | head -1)
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
root=$dir/root
mkdir -p "$root"/{bin,proc,sys,dev,mods,lower,rw,new}
cp "$(command -v busybox)" "$root/bin/"
for b in sh mount cat insmod poweroff mkdir chroot; do ln -s busybox "$root/bin/$b"; done
[ -e "$kr/lib/modules/$ver/modules.dep.bin" ] || depmod -b "$kr" "$ver"
n=100
for m in 9pnet_virtio 9p overlay; do
    for f in $(modprobe -d "$kr" -S "$ver" --show-depends $m | awk '$1=="insmod"{print $2}'); do
        n=$((n + 1))
        zstd -qdc "$f" >"$root/mods/$n-$(basename "$f" .zst)"
    done
done
cat >"$root/init" <<EOF
#!/bin/busybox sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in /mods/*; do insmod \$m 2>/dev/null; done
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose,ro root /lower
mount -t tmpfs tmpfs /rw; mkdir /rw/up /rw/work
mount -t overlay -o lowerdir=/lower,upperdir=/rw/up,workdir=/rw/work overlay /new
mount -t proc proc /new/proc; mount -t sysfs sys /new/sys; mount --bind /dev /new/dev
mkdir -p /new/dev/pts /new/dev/shm; mount -t devpts pts /new/dev/pts; mount -t tmpfs shm /new/dev/shm
mount -t tmpfs tmpfs /new/tmp; mount -t tmpfs tmpfs /new/run
cat >/new/tmp/run.sh <<'RUN'
export HOME=$HOME PATH=$PATH:/usr/sbin:/sbin FRR_TEST_ALL=1 RUST_BACKTRACE=0
for m in dummy veth vrf bonding 8021q macvlan bridge vxlan ip_gre ip6_gre mpls_router mpls_iptunnel mpls_gso nft_compat nft_log xt_NFLOG nfnetlink_log xt_hashlimit; do
    modprobe -d $kr -S $ver \$m
done
ip link set lo up
echo 0 >/proc/sys/kernel/printk
cd $PWD
$(printf '%q ' "$@")
[ \$? = 0 ] && echo VM-OK
RUN
chroot /new /bin/bash /tmp/run.sh
poweroff -f
EOF
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) >"$dir/initrd"
timeout "${VM_TIMEOUT:-600}" qemu-system-x86_64 -accel kvm -accel tcg,thread=multi -cpu max -smp 4 -m "${VM_MEM:-3072}" \
    -kernel "$kr/boot/vmlinuz-$ver" -initrd "$dir/initrd" -append "console=ttyS0 quiet panic=-1" \
    -virtfs local,path=/,mount_tag=root,security_model=none,readonly=on,multidevs=remap \
    -nographic -no-reboot -net none 2>&1 | tee "$dir/log"
grep -q VM-OK "$dir/log"
