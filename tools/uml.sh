#!/bin/bash
# Run a command as root on this machine's files under a Linux of its own that is an ordinary
# program here (User Mode Linux): it has all that the tests need of a kernel (IPv6, VRF,
# MPLS, ...), and waiting takes no time in it, as its clock goes on to the next timer
# whenever there is nothing to do. So the tests take only the time they compute. Changes to
# files are lost at the end, except below $VM_SHARE.
#
#   uml.sh COMMAND [ARGS...]
#   uml.sh --build              only build it, which the first use does otherwise
#
# UML_REALTIME=1: waiting takes as long as it does elsewhere. VM_TIMEOUT: seconds (default
# 600). UML_CPU: the CPU to run on. It has only one, so start several for several commands.
# For a kernel as distributions have it, and several CPUs, there is tools/vmroot.sh.
#
# Building downloads the source from kernel.org and takes some minutes; the result is kept
# in $UML_CACHE (default ~/.cache/frr-rust). Needs gcc, make, patch, flex, bison
# and bc.
set -euo pipefail
version=7.4 sum=59e4a4492710120c2bbbb4308a230137d40e5c3addfda656ef443153f02c5db6
tools=$(cd "$(dirname "$0")" && pwd)
cache=${UML_CACHE:-$HOME/.cache/frr-rust}
# Another one for another configuration.
linux=$cache/linux-$version-$(cat "$tools"/uml.{config,patch} | sha256sum | cut -c1-12)

build() {
    mkdir -p "$cache"
    exec 8>"$cache/lock"; flock 8
    [ ! -x "$linux" ] || return 0
    echo "building Linux $version for the tests, once: some minutes" >&2
    local d=$cache/build; rm -rf "$d"; mkdir "$d"
    curl -fsSL --retry 3 -o "$d/linux.tar.xz" "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar.xz"
    echo "$sum  $d/linux.tar.xz" | sha256sum -c --quiet
    tar -C "$d" -xf "$d/linux.tar.xz"
    (cd "$d/linux-$version"
     patch -s -p1 <"$tools/uml.patch"
     export ARCH=um
     make -s defconfig
     scripts/kconfig/merge_config.sh -m -O . .config "$tools/uml.config" >/dev/null
     make -s olddefconfig
     make -s -j"$(nproc)" linux) >"$cache/build.log" 2>&1 || { tail -30 "$cache/build.log" >&2; return 1; }
    strip -o "$linux.new" "$d/linux-$version/linux"
    mv "$linux.new" "$linux"
    rm -rf "$d"
}
[ -x "$linux" ] || build
[ "${1:-}" != --build ] || { echo "$linux"; exit 0; }

dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
mem=$(mktemp -d -p /dev/shm 2>/dev/null) || mem=$dir; trap 'rm -rf "$dir" "$mem"' EXIT
share=${VM_SHARE:-$dir/share}; mkdir -p "$share" "$dir/out"
share=$(realpath "$share")
cat >"$dir/init" <<EOF
#!/bin/bash
# This machine's files are at / and cannot be changed: what is written goes to memory.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd /; mount -t tmpfs tmpfs /mnt; mkdir /mnt/up /mnt/work /mnt/new
mount -t overlay -o lowerdir=/,upperdir=/mnt/up,workdir=/mnt/work overlay /mnt/new
cd /mnt/new
mount -t proc proc proc; mount -t sysfs sys sys; mount -t devtmpfs dev dev
ln -s /proc/self/fd dev/fd; ln -s fd/0 dev/stdin; ln -s fd/1 dev/stdout; ln -s fd/2 dev/stderr
mkdir -p dev/pts dev/shm; mount -t devpts pts dev/pts; mount -t tmpfs shm dev/shm
mount -t tmpfs tmpfs tmp; mount -t tmpfs tmpfs run
mkdir -p ./$(printf %q "$share") tmp/.out
mount -t hostfs none ./$(printf %q "$share") -o $(printf %q "$share")
mount -t hostfs none tmp/.out -o $dir/out
cat >tmp/.run <<'RUN'
ip link set lo up
echo vm >/proc/sys/kernel/hostname
cd $(printf %q "$PWD")
$(printf '%q ' "$@")
echo \$? >/tmp/.out/status
RUN
$(export -p | grep -vE '^declare -x (PWD|OLDPWD|TMPDIR|SHLVL)')
export PATH=\$PATH:/usr/sbin:/sbin RUST_BACKTRACE=\${RUST_BACKTRACE-0}
chroot . /bin/bash /tmp/.run </dev/null
echo o >proc/sysrq-trigger; sleep 5
EOF
chmod +x "$dir/init"
travel=time-travel; [ -z "${UML_REALTIME:-}" ] || travel=
# Its memory is a file, only as large as what is used. All its processes are on the same CPU,
# as they always wait for each other: much faster.
TMPDIR=$mem taskset -c "${UML_CPU:-$((RANDOM % $(nproc)))}" timeout -k 5 "${VM_TIMEOUT:-600}" "$linux" mem="${VM_MEM:-3072}M" umid="frr$$" uml_dir="$dir" $travel seccomp=auto \
    root=/dev/root rootfstype=hostfs hostfs=/ ro init="$dir/init" quiet loglevel=1 con0=null,fd:1 con=null </dev/null 2>"$dir/err" || true
[ "$(cat "$dir/out/status" 2>/dev/null)" = 0 ] || { echo "uml.sh: failed"; grep -v '^Warning: tempdir' "$dir/err" | tail -5; exit 1; }
