#!/bin/bash
# Run a command as root in a virtual machine that sees this machine's files, with
# a distribution kernel: for tests that need IPv6, VRF or MPLS where the host's
# kernel has none. What the command writes is lost, except below $VM_SHARE.
#
#   vm.sh KERNEL MODULE_ROOT COMMAND [ARGS...]
#
# KERNEL and MODULE_ROOT as for vmtest.sh. Needs qemu-system-x86, busybox-static,
# cpio, kmod and zstd or xz. No KVM needed.
set -euo pipefail
kernel=$1 modroot=$(realpath "$2"); shift 2
ver=$(ls "$modroot/lib/modules" | head -1)
share=${VM_SHARE:-$(mktemp -d)}
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
root=$dir/root
mkdir -p "$root"/{bin,proc,sys,dev,mods,host,rw,new} "$share"
cp "$(command -v busybox)" "$root/bin/"
for b in sh mount insmod mkdir switch_root; do ln -s busybox "$root/bin/$b"; done
# A module without its compression: Ubuntu has .ko.zst, Debian .ko.xz.
ko() { case $1 in *.zst) zstd -qdc "$1" ;; *.xz) xz -dc "$1" ;; *) cat "$1" ;; esac; }
n=100
for m in 9pnet_virtio 9p overlay; do
    for f in $(modprobe -d "$modroot" -S "$ver" --show-depends $m | awk '$1=="insmod"{print $2}'); do
        b=$(basename "$f"); b=${b%.ko*}.ko
        ls "$root/mods" | grep -q -- "-$b\$" && continue
        n=$((n + 1))
        ko "$f" >"$root/mods/$n-$b"
    done
done
cat >"$root/init" <<'EOF'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
for m in /mods/*; do insmod $m; done
O=trans=virtio,version=9p2000.L,msize=512000
mount -t 9p -o ro,cache=loose,$O host /host
mount -t tmpfs tmpfs /rw; mkdir /rw/u /rw/w
mount -t overlay -o lowerdir=/host,upperdir=/rw/u,workdir=/rw/w overlay /new
mkdir -p /new/proc /new/sys /new/dev /new/share
mount -t 9p -o $O share /new/share
exec switch_root /new /bin/bash /share/.vm-init
EOF
chmod +x "$root/init"
cat >"$share/.vm-init" <<EOF
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /dev/shm /dev/pts; mount -t tmpfs tmpfs /dev/shm; mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /var/run; mkdir -p /run/netns
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
for m in dummy veth vrf bridge 8021q mpls_router mpls_iptunnel sch_netem ip6_gre; do modprobe -d $modroot \$m || true; done
sysctl -qw net.mpls.platform_labels=1048575 net.ipv4.tcp_l3mdev_accept=1 net.ipv4.raw_l3mdev_accept=1
ip link set lo up
cd $(printf '%q' "$PWD")
$(printf '%q ' "$@") >/share/out 2>&1
echo \$? >/share/status
sync; echo o >/proc/sysrq-trigger; sleep 5
EOF
rm -f "$share/status"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) >"$dir/initrd"
timeout "${VM_TIMEOUT:-600}" qemu-system-x86_64 -accel kvm -accel tcg,thread=multi -cpu max -smp "${VM_CPUS:-4}" -m "${VM_MEM:-3072}" \
    -kernel "$kernel" -initrd "$dir/initrd" -append "console=ttyS0 quiet panic=-1" \
    -virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap \
    -virtfs local,path="$share",mount_tag=share,security_model=none,multidevs=remap \
    -nographic -no-reboot -net none >"$dir/log" 2>&1 || true
cat "$share/out" 2>/dev/null
[ "$(cat "$share/status" 2>/dev/null)" = 0 ] || { echo "vm.sh: failed; console:"; tail -20 "$dir/log"; exit 1; }
