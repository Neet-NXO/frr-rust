#!/bin/sh
# Installs the newest release of frr-rust, in the place of FRR if that is there.
#
#   curl -fsSL https://raw.githubusercontent.com/neet-nxo/frr-rust/main/install.sh | sudo sh
#
# With options: ... | sudo sh -s -- --check
#
# What a release has to look like, for this script to find the packages:
# - A GitHub release that is neither a draft nor a pre-release, with the tag vVERSION.
# - Its files include SHA256SUMS, the output of `sha256sum` for all packages. This list is
#   all that the script reads to choose one.
# - Names (GitHub changes a `~`, so there is none):
#     frr-rust_VERSION_DISTRO_ARCH.deb      frr-rust_0.1.0_debian13_amd64.deb, ..._ubuntu24.04_...
#     frr-rust-VERSION-N.DISTRO.ARCH.rpm    frr-rust-0.1.0-1.el7.x86_64.rpm, ....fc43....
#     frr-rust-VERSION-N-ARCH.pkg.tar.zst   frr-rust-0.1.0-1-x86_64.pkg.tar.zst
#   Without DISTRO (and what separates it) a package is for all that use its format. The
#   script takes the package for the newest DISTRO that is not newer than the system.
# - The package is called frr-rust, conflicts with frr, and has /usr/sbin/frr,
#   /usr/bin/vtysh and frr.service.
# - The payload of the rpm for CentOS 7 is not compressed with zstd, which its rpm does not
#   know: built on version 8 or older it is not.
# - MIN_KERNEL below is what the program of the release needs.
# After the first release, and after changes to the packages, install one with this script.

# shellcheck disable=SC3043  # `local`: every shell that is /bin/sh somewhere has it.
set -eu

REPO=neet-nxo/frr-rust
MIN_KERNEL=3.10
BACKUPS=/var/backups/frr-rust
LOG=/var/log/frr-rust-install.log
DAEMONS="watchfrr mgmtd zebra staticd bgpd ospfd ospf6d isisd fabricd ripd ripngd eigrpd babeld"
DAEMONS="$DAEMONS ldpd bfdd pimd pim6d nhrpd vrrpd pbrd pathd sharpd"

usage() {
	cat <<'E'
Usage: install.sh [options]
Installs the newest release of frr-rust. FRR, from packages or built from its source,
is uninstalled: its configuration is tried out first and stays, its routes stay
in the kernel until the new program has started and withdraws them, and FRR comes back
by itself if it does not start.

  --check          tell what is here and what would be done, and change nothing
  -y, --yes        replace FRR without asking
  --rollback       bring back the FRR that was replaced, with its configuration
  --version X      this release instead of the newest one
  --from PLACE     take SHA256SUMS and the packages from this directory or URL, for
                   machines that cannot reach GitHub
  --use-running    take the configuration that FRR runs with, not the saved one
  --force          go on although parts of the configuration are not accepted, or although
                   this version is already installed
E
}

say() {
	# The terminal may be gone: the connection may well go through this router.
	echo "$*" >>"$LOG" 2>/dev/null || true
	echo "$*" 2>/dev/null || true
}
step() { say "==> $*"; }
warn() { say "  ! $*"; }
die() {
	say "error: $*"
	exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }
# Is version $1 at least $2?
at_least() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]; }
quiet() { "$@" >>"$LOG" 2>&1 </dev/null; }
indent() { while IFS= read -r l; do say "      $l"; done; }

### The system

os_release() { (
	# shellcheck disable=SC1091
	. /etc/os-release 2>/dev/null || true
	eval "echo \"\${$1:-}\""
); }

detect_system() {
	local id glibc
	id=$(os_release ID)
	KERNEL=$(uname -r)
	if have apt-get && have dpkg; then
		FORMAT=deb ARCH=$(dpkg --print-architecture)
		case $id in
		debian) DIST=debian DISTVER=$(os_release VERSION_ID) ;;
		ubuntu) DIST=ubuntu DISTVER=$(os_release VERSION_ID) ;;
		*)
			# Derived from one of them, with version numbers of its own.
			case $(os_release UBUNTU_CODENAME) in
			bionic) DIST=ubuntu DISTVER=18.04 ;;
			focal) DIST=ubuntu DISTVER=20.04 ;;
			jammy) DIST=ubuntu DISTVER=22.04 ;;
			noble) DIST=ubuntu DISTVER=24.04 ;;
			resolute) DIST=ubuntu DISTVER=26.04 ;;
			*) DIST=debian DISTVER=$(sed -n 's/^\([0-9]*\).*/\1/p' /etc/debian_version 2>/dev/null || true) ;;
			esac
			;;
		esac
		# testing and unstable have no number.
		DISTVER=${DISTVER:-99}
	elif have rpm && { have dnf || have yum; }; then
		FORMAT=rpm ARCH=$(uname -m)
		DISTVER=$(rpm -E '%{?fedora}')
		if [ -n "$DISTVER" ]; then
			DIST="fc"
		else
			DIST=el DISTVER=$(rpm -E '%{?rhel}')
		fi
		if [ -z "$DISTVER" ]; then
			# Amazon Linux, openEuler and others: what a program needs is the C library.
			glibc=$(getconf GNU_LIBC_VERSION | sed 's/.* //')
			for DISTVER in 10:2.39 9:2.34 8:2.28 7:2.17 0:0; do
				at_least "$glibc" "${DISTVER#*:}" && break
			done
			DISTVER=${DISTVER%:*}
		fi
	elif have pacman; then
		FORMAT=arch ARCH=$(uname -m) DIST=arch DISTVER=0
	else
		die "no package manager that is supported: apt, dnf, yum or pacman"
	fi
	say "System:   $(os_release PRETTY_NAME) ($ARCH), packages for $DIST${DISTVER#0} or older"
	say "Kernel:   $KERNEL"
	at_least "${KERNEL%%-*}" "$MIN_KERNEL" || die "Linux $MIN_KERNEL or newer is needed"
	[ -d /run/systemd/system ] || die "systemd does not run here. For containers there is the Dockerfile in the repository."
}

has_module() {
	[ -d "/sys/module/$1" ] || grep -qs "/$1\.ko" "/lib/modules/$KERNEL/modules.builtin" ||
		modinfo "$1" >/dev/null 2>&1
}

# What the configuration $1 needs and the kernel does not have.
check_kernel() {
	local module pattern missing=
	while read -r module pattern; do
		if grep -Eq "$pattern" "$1" && ! has_module "$module"; then
			missing="$missing $module"
		fi
	done <<'E'
vrf ^vrf |^router .* vrf [^d]
mpls_router ^mpls |^ *mpls (enable|bgp)|label vpn export|^ *segment-routing( on)?$
vxlan advertise-all-vni|^ *vni [0-9]
macvlan ^ *vrrp [0-9]
E
	[ -n "$missing" ] || return 0
	warn "The configuration needs what this kernel does not have:$missing"
	case $FORMAT in
	deb) say "    Ubuntu has them in linux-modules-extra-$KERNEL; kernels named \"cloud\" may lack them." ;;
	rpm) say "    They may be in kernel-modules-extra, or need a newer kernel." ;;
	esac
}

### The FRR that is here

# Installed packages as lines "NAME VERSION", for names that begin with $1.
packages() {
	case $FORMAT in
	deb) dpkg-query -W -f '${Package} ${Version} ${Status}\n' "$1*" 2>/dev/null | sed -n 's/ [a-z]* ok installed$//p' ;;
	rpm) rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' "$1*" ;;
	arch) pacman -Q | grep "^$1" || true ;;
	esac
}

owned() {
	case $FORMAT in
	# Where /lib is a link to /usr/lib, dpkg knows a file by one of the names only.
	deb) dpkg -S "$1" >/dev/null 2>&1 || dpkg -S "/usr$1" >/dev/null 2>&1 || dpkg -S "${1#/usr}" >/dev/null 2>&1 ;;
	rpm) rpm -qf "$1" >/dev/null 2>&1 ;;
	arch) pacman -Qo "$1" >/dev/null 2>&1 ;;
	esac
}

# Processes of FRR that share the network with us, as "PID NAME"; `foreign` for those of
# containers, which cannot be replaced from here.
processes() {
	local p name where
	for p in /proc/[0-9]*; do
		name=$(cat "$p/comm" 2>/dev/null) || continue
		case " $DAEMONS " in *" $name "*) ;; *) continue ;; esac
		[ "$(readlink "$p/ns/net")" = "$(readlink /proc/self/ns/net)" ] || continue
		where=own
		[ "$(readlink "$p/ns/pid")" = "$(readlink /proc/self/ns/pid)" ] || where=foreign
		[ "$where" != "$1" ] || echo "${p#/proc/} $name"
	done
}

# The packages of FRR; not those that only name a repository, hold a policy or can stay.
old_packages() { packages frr | grep -Ev '^frr-rust|-(repo|selinux|doc|dbg|dbgsym|debuginfo|debugsource) ' || true; }

detect_frr() {
	local d f p
	OLD_PKGS=$(old_packages)
	OWN=$(packages frr-rust | sed -n 's/^frr-rust //p')
	if [ -n "$(packages quagga)" ]; then
		die "Quagga is installed. Its configuration is not taken over; remove it first."
	fi
	# Built from source: files that belong to no package.
	OLD_FILES=
	for d in /usr/lib/frr /usr/libexec/frr /usr/local/lib/frr /usr/local/libexec/frr /usr/local/sbin \
		/usr/local/bin /usr/sbin /usr/bin /opt/frr/sbin /opt/frr/bin /usr/local/frr/sbin /usr/local/frr/bin; do
		[ -d "$d" ] && [ ! -L "$d" ] || continue
		for f in $DAEMONS vtysh frrinit.sh frrcommon.sh watchfrr.sh frr frr-reload frr-reload.py; do
			f=$d/$f
			if [ -f "$f" ] && ! owned "$f"; then OLD_FILES="$OLD_FILES $f"; fi
		done
	done
	RUNNING=$(processes own)
	f=$(processes foreign)
	if [ -n "$f" ]; then
		echo "$f" | indent
		die "these processes of FRR are in a container that shares this machine's network. Stop it first."
	fi
	# Something that belongs to FRR, but not FRR itself, is no router to go back to.
	if [ -n "$OWN" ] && ! echo "$OLD_PKGS" | grep -q '^frr '; then OLD_PKGS=; fi
	OLD=none
	if [ -n "$OLD_PKGS" ]; then OLD=packages; elif [ -n "$OLD_FILES" ]; then OLD=files; fi

	# The services they run in.
	UNITS=
	if [ $OLD != none ] && systemctl -q is-active frr.service; then UNITS=" frr.service"; fi
	for p in $(echo "$RUNNING" | cut -d ' ' -f 1); do
		f=$(sed -n 's,.*/\([^/]*\.service\)\(/.*\)\{0,1\}$,\1,p' "/proc/$p/cgroup" 2>/dev/null | head -n 1)
		case "$UNITS " in *" $f "*) ;; *) UNITS="$UNITS${f:+ $f}" ;; esac
	done

	case $OLD in
	packages) say "FRR:      $(echo "$OLD_PKGS" | tr '\n' ',' | sed 's/,$//; s/,/, /g')" ;;
	files) say "FRR:      built from source:$OLD_FILES" ;;
	none) say "FRR:      not installed" ;;
	esac
	[ -z "$OWN" ] || say "frr-rust: $OWN"
	[ -z "$RUNNING" ] || say "Running:  $(echo "$RUNNING" | cut -d ' ' -f 2 | tr '\n' ' ')"
	# Processes without files we know would come back at the next boot.
	if [ $OLD = none ] && [ -n "$RUNNING" ]; then
		die "FRR runs, but where it is installed is not known. Remove it first."
	fi
}

### Its configuration

# FRR's configuration as one file, $WORK/frr.conf. Empty if there is none.
collect_config() {
	local d f profile
	CONF_DIR=/etc/frr
	for d in /etc/frr /usr/local/etc/frr /opt/frr/etc/frr /opt/frr/etc /usr/local/etc; do
		if [ -e "$d/frr.conf" ] || [ -e "$d/zebra.conf" ] || [ -e "$d/bgpd.conf" ]; then
			CONF_DIR=$d
			break
		fi
	done
	: >"$WORK/frr.conf"
	: >"$WORK/running.conf"
	if [ -n "$RUNNING" ]; then
		timeout 60 vtysh -c 'show running-config' 2>/dev/null </dev/null |
			sed '/^Building configuration/d; /^Current configuration/d; /^end$/d' >"$WORK/running.conf" || true
	fi
	if [ -n "$USE_RUNNING" ]; then
		[ -s "$WORK/running.conf" ] || die "FRR does not tell its running configuration"
		cp "$WORK/running.conf" "$WORK/frr.conf"
		say "Config:   the running one"
	elif [ -e "$CONF_DIR/frr.conf" ]; then
		cat "$CONF_DIR/frr.conf" >"$WORK/frr.conf"
		say "Config:   $CONF_DIR/frr.conf"
	else
		# A file for every process, which FRR reads only if there is no frr.conf.
		set --
		for d in $DAEMONS; do
			f=$CONF_DIR/$d.conf
			[ -s "$f" ] || continue
			set -- "$@" "$f"
			{ cat "$f" && echo && echo '!'; } >>"$WORK/frr.conf"
		done
		[ $# = 0 ] || say "Config:   $*, put together as /etc/frr/frr.conf"
	fi
	[ -s "$WORK/frr.conf" ] || return 0

	# Where FRR has the profile outside the configuration, it is needed inside.
	profile=$(sed -n 's/^ *frr_profile="\{0,1\}\([a-z]*\).*/\1/p' "$CONF_DIR/daemons" 2>/dev/null | tail -n 1 || true)
	if [ -n "$profile" ] && [ "$profile" != traditional ] && ! grep -q '^frr defaults' "$WORK/frr.conf"; then
		say "    with \"frr defaults $profile\", from $CONF_DIR/daemons"
		{ echo "frr defaults $profile" && cat "$WORK/frr.conf"; } >"$WORK/with" && mv "$WORK/with" "$WORK/frr.conf"
	fi
}

# Statements only: how they are arranged does not matter.
statements() {
	sed 's/^[[:space:]]*//; s/[[:space:]]*$//' "$1" |
		grep -Ev '^$|^!|^#|^exit|^end$|^frr (version|defaults)|^hostname |^service integrated|^no ipv?6? forwarding' | sort -u || true
}

# Lists and route maps that $1 refers to and does not define. FRR lets all routes pass at
# many of these places.
undefined() {
	awk '
	function def(kind, name) { if (name != "") defined[kind " " name] = 1 }
	function use(kind, name) { if (name != "" && !((kind " " name) in used)) { used[kind " " name] = 1; order[++n] = kind " " name } }
	{ sub(/\r$/, "") }
	$1 ~ /^[!#]/ || $1 == "no" || $1 == "description" || $3 == "description" || $1 == "call" { next }
	$1 == "route-map" && $3 ~ /^(permit|deny)$/ { def("route-map", $2); next }
	$1 == "route-map" && $2 == "vpn" { use("route-map", $4); next }
	$2 == "prefix-list" && $1 ~ /^ip(v6)?$/ { def("prefix-list", $3); next }
	$1 == "access-list" { def("access-list", $2); next }
	$2 == "access-list" { def("access-list", $3); next }
	$2 == "as-path" && $3 == "access-list" { def("as-path access-list", $4); next }
	$2 ~ /community-list$/ { def("community-list", $3 ~ /^(standard|expanded)$/ ? $4 : $3); next }
	$1 == "match" && $2 == "as-path" { use("as-path access-list", $3); next }
	$1 == "match" && $2 ~ /^(large-|ext)?community$/ { use("community-list", $3); next }
	$1 == "match" && $2 ~ /^ip(v6)?$/ && $3 ~ /^(address|next-hop|route-source)$/ && $4 !~ /^(prefix-list|prefix-len|address|type)$/ && $4 !~ /:/ { use("access-list", $4); next }
	{
		for (i = 1; i < NF; i++) {
			if ($i ~ /^(route-map|unsuppress-map|advertise-map|exist-map|non-exist-map|table-map)$/) use("route-map", $(i + 1))
			else if ($i == "prefix-list") use("prefix-list", $(i + 1))
			else if ($i ~ /^(filter-list|distribute-list)$/ && $(i + 1) == "prefix") use("prefix-list", $(i + 2))
			else if ($i == "filter-list") use("as-path access-list", $(i + 1))
			else if ($i == "distribute-list") use("access-list", $(i + 1))
		}
	}
	END { for (i = 1; i <= n; i++) if (!(order[i] in defined)) print order[i] }' "$1"
}

# What will be different from now on, though no statement is rejected.
check_habits() {
	local daemon pattern off='' name options
	if [ -s "$WORK/running.conf" ] && [ -z "$USE_RUNNING" ]; then
		statements "$WORK/frr.conf" >"$WORK/a"
		statements "$WORK/running.conf" >"$WORK/b"
		# In the C locale, like sort above.
		comm -13 "$WORK/a" "$WORK/b" >"$WORK/unsaved"
		if [ -s "$WORK/unsaved" ]; then
			warn "FRR runs with statements that are not in the file, perhaps never saved or only written"
			say "    differently. The file is used; --use-running takes the running configuration instead:"
			head -n 10 "$WORK/unsaved" | indent
			[ "$(wc -l <"$WORK/unsaved")" -le 10 ] || say "      ... $(wc -l <"$WORK/unsaved") in all"
		fi
	fi
	undefined "$WORK/frr.conf" >"$WORK/undefined" || true
	if [ -s "$WORK/undefined" ]; then
		warn "Referred to, but not defined. Nothing passes there now, where FRR may let all routes pass:"
		head -n 20 "$WORK/undefined" | indent
		[ "$(wc -l <"$WORK/undefined")" -le 20 ] || say "      ... $(wc -l <"$WORK/undefined") in all"
	fi
	name=$(sed -n 's/^hostname \([^ ]*\).*/\1/p' "$WORK/frr.conf" | tail -n 1)
	if [ -n "$name" ] && [ "$name" != "$(uname -n)" ]; then
		warn "\"hostname $name\" now also sets the name of the system, which is $(uname -n)"
	fi
	[ -r "$CONF_DIR/daemons" ] || return 0
	while read -r daemon pattern; do
		if grep -Eq "^ *$daemon=\"?no" "$CONF_DIR/daemons" && grep -Eq "$pattern" "$WORK/frr.conf"; then
			off="$off $daemon"
		fi
	done <<'E'
bgpd ^router bgp
ospfd ^router ospf( |$)
ospf6d ^router ospf6
isisd ^router isis
fabricd ^router openfabric
ripd ^router rip$
ripngd ^router ripng
eigrpd ^router eigrp
babeld ^router babel
ldpd ^mpls ldp
pimd ^ *ip pim|^router pim( |$)
pim6d ^ *ipv6 pim|^router pim6
nhrpd ^ *ip nhrp
vrrpd ^ *vrrp [0-9]
pbrd ^pbr-map
bfdd ^bfd$
E
	if [ -n "$off" ]; then
		warn "Switched off in $CONF_DIR/daemons, but configured. All that is configured runs now:$off"
	fi
	options=$(sed -n 's/^ *\([a-z0-9]*\)_options=[("]*\([^")]*\).*/\1 \2/p' "$CONF_DIR/daemons" |
		sed -E 's/ +-A +(127\.0\.0\.1|::1)//g; s/ +-M +(snmp|rpki|bmp|irdp)//g; s/ +-s +90000000//g; s/ +--daemon//g; s/ +-d( |$)/ /g; s/ +$//' |
		grep ' ' || true)
	if [ -n "$options" ]; then
		warn "Options in $CONF_DIR/daemons that are not taken over:"
		echo "$options" | indent
	fi
}

### The new package

fetch() {
	case $FROM in
	/*) cp "$FROM/$1" "$WORK/pkg/$1" ;;
	*)
		if have curl; then
			curl -fsSL --retry 3 --connect-timeout 20 -o "$WORK/pkg/$1" "$FROM/$1"
		elif have wget; then
			wget -q -t 3 -T 20 -O "$WORK/pkg/$1" "$FROM/$1"
		else
			die "curl or wget is needed"
		fi
		;;
	esac 2>>"$LOG"
}

# Of the names on standard input the best for this system.
choose() {
	local n tag dist
	while read -r n; do
		case $FORMAT:$n in
		deb:frr-rust_*_"$ARCH".deb)
			tag=${n#frr-rust_} tag=${tag%_"$ARCH".deb}
			case $tag in *_*) tag=${tag#*_} ;; *) tag= ;; esac
			;;
		rpm:frr-rust-[0-9]*."$ARCH".rpm)
			tag=${n%."$ARCH".rpm} tag=${tag##*-}
			case $tag in *.*) tag=${tag#*.} ;; *) tag= ;; esac
			;;
		arch:frr-rust-[0-9]*-"$ARCH".pkg.tar.*) tag= ;;
		*) continue ;;
		esac
		dist=${tag%%[0-9]*} tag=${tag#"${tag%%[0-9]*}"} tag=${tag%%[!0-9.]*}
		if [ -z "$dist" ]; then
			echo "0 $n"
		elif [ "$dist" = "$DIST" ] && at_least "$DISTVER" "$tag"; then
			echo "$tag $n"
		fi
	done | sort -V | tail -n 1 | cut -d ' ' -f 2
}

get_package() {
	local sum
	mkdir "$WORK/pkg"
	step "Looking for a package in $FROM"
	fetch SHA256SUMS || die "there is no release here, or it cannot be reached (see $LOG)"
	PKG=$(sed 's/^[0-9a-f]* [ *]//' "$WORK/pkg/SHA256SUMS" | choose)
	if [ -z "$PKG" ]; then
		sed 's/^[0-9a-f]* [ *]//' "$WORK/pkg/SHA256SUMS" | indent
		die "none of these packages is for $DIST${DISTVER#0} $ARCH"
	fi
	fetch "$PKG" || die "cannot download $PKG (see $LOG)"
	sum=$(sha256sum "$WORK/pkg/$PKG" | cut -d ' ' -f 1)
	grep -q "^$sum [ *]$PKG\$" "$WORK/pkg/SHA256SUMS" || die "$PKG is damaged: its checksum is wrong"
	PKG=$WORK/pkg/$PKG
	case $FORMAT in
	deb) NEW=$(dpkg-deb -f "$PKG" Version) ;;
	rpm) NEW=$(rpm -qp --nosignature --qf '%{VERSION}-%{RELEASE}' "$PKG") ;;
	arch) NEW=$(pacman -Qp "$PKG" | cut -d ' ' -f 2) ;;
	esac
	say "    ${PKG##*/}"
}

# Let the new program read the configuration, before anything is changed.
try_config() {
	local t="$WORK/new" r=0 new
	[ -s "$WORK/frr.conf" ] || return 0
	step "Trying the configuration out with the new program"
	mkdir "$t"
	case $FORMAT in
	deb) dpkg-deb -x "$PKG" "$t" ;;
	rpm) quiet rpm --root "$t" -i --nodeps --noscripts --nosignature "$PKG" || true ;;
	arch) bsdtar -xf "$PKG" -C "$t" ;;
	esac
	new=$t/usr/sbin/frr
	# Where the two directories are one, a package may only name this one.
	[ -e "$new" ] || new=$t/usr/bin/frr
	if ! quiet "$new" -l; then
		warn "Not possible: the new program does not run yet, perhaps for want of a library (see $LOG)"
		return 0
	fi
	"$new" -C -f "$WORK/frr.conf" >"$WORK/rejected" 2>&1 </dev/null || r=$?
	if [ $r = 0 ]; then
		say "    All statements are accepted."
		# Some may have no effect here.
		[ ! -s "$WORK/rejected" ] || sed "s,$WORK/,," "$WORK/rejected" | head -n 40 | indent
		return 0
	fi
	warn "Not accepted:"
	sed "s,$WORK/,," "$WORK/rejected" | head -n 40 | indent
	[ "$(wc -l <"$WORK/rejected")" -le 40 ] || say "      ... $(wc -l <"$WORK/rejected") in all"
	REJECTED=1
}

# Install packages $3... in the place of $2. With the mode `fetch` it only gets what is
# needed for that and finds out whether it can be done; `install` does it, if possible
# with what is there already: the network may depend on the router.
packages_swap() {
	local mode="$1"
	shift
	case $mode in
	fetch) swap fetch "$@" ;;
	install) swap offline "$@" || swap online "$@" ;;
	esac
}

no_excludes() {
	if dnf --version 2>/dev/null | grep -q '^dnf5'; then echo '--setopt=disable_excludes=*'; else echo --disableexcludes=all; fi
}

swap() {
	local mode="$1" remove="$2" flags='' p
	shift 2
	case $FORMAT:$mode in
	deb:fetch) flags=--download-only ;;
	deb:offline) flags=--no-download ;;
	rpm:fetch) flags=--downloadonly ;;
	rpm:offline) flags=-C ;;
	esac
	# Named, because apt keeps a package that is on hold otherwise.
	if [ $FORMAT = deb ]; then
		for p in $remove; do set -- "$@" "$p-"; done
	fi
	# Whoever keeps FRR at its version, or from being installed, does not mean this. An
	# `exclude=frr*` would also match frr-rust.
	if [ $FORMAT = rpm ]; then flags="$flags $(no_excludes)"; fi
	case $FORMAT in
	deb)
		# shellcheck disable=SC2086
		quiet env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y $flags --reinstall --allow-downgrades --allow-change-held-packages \
			--no-install-recommends -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef \
			-o DPkg::Lock::Timeout=120 "$@"
		;;
	rpm)
		if have dnf; then
			# shellcheck disable=SC2086
			quiet dnf install -y $flags --allowerasing --setopt=localpkg_gpgcheck=0 --setopt=install_weak_deps=0 "$@"
		else
			{
				for p in $remove; do echo "remove $p"; done
				for p in "$@"; do echo "install $p"; done
				echo run
			} >"$WORK/yum"
			# shellcheck disable=SC2086
			quiet yum shell -y $flags "$WORK/yum" || return 1
			# It ends without an error even if it did nothing.
			[ "$mode" = fetch ] || rpm -q --quiet "$(rpm -qp --nosignature "$1")"
		fi
		;;
	arch)
		[ "$mode" != fetch ] || return 0
		# --noconfirm would decline to remove what is in conflict.
		yes 2>/dev/null | pacman -U "$@" >>"$LOG" 2>&1
		;;
	esac
}

# rpm keeps a package whose script for the removal fails, though the one that takes its
# place is there by then.
rpm_leftover() {
	# shellcheck disable=SC2086
	[ -z "$1" ] || quiet rpm -e --noscripts --nodeps $1
}

### Replacing

confirm() {
	local a
	[ -z "$YES" ] || return 0
	if ! (: >/dev/tty) 2>/dev/null; then
		die "there is no terminal to ask on. Add -y to go on."
	fi
	printf 'Go on? [y/N] ' >/dev/tty
	read -r a </dev/tty || a=
	case $a in y | Y | yes) ;; *) die "nothing has been changed" ;; esac
}

# Neighbors of BGP with a session. Of a line of the summary, the version is the second
# word and the tenth is a number only then.
sessions() {
	timeout 20 vtysh -c 'show bgp vrf all summary' 2>/dev/null </dev/null |
		awk '$2 == 4 && $10 ~ /^([0-9]+|\(Policy\))$/ { print $1 }' | sort -u || true
}

backup() {
	local n p
	step "Saving FRR in $SAVE"
	mkdir -p "$SAVE/files" "$SAVE/packages"
	chmod 700 "$BACKUPS" "$SAVE"
	cp -p /etc/hostname "$SAVE/hostname" 2>/dev/null || true
	[ ! -d "$CONF_DIR" ] || [ "$CONF_DIR" = /usr/local/etc ] || cp -a "$CONF_DIR" "$SAVE/etc"
	cp "$WORK/running.conf" "$SAVE/running.conf"
	{
		echo "OLD=$OLD"
		echo "OLD_PKGS='$OLD_PKGS'"
		echo "CONF_DIR='$CONF_DIR'"
		echo "WAS_RUNNING='${RUNNING:+1}'"
		echo "UNITS='$UNITS'"
		echo "HOST='$(uname -n)'"
		echo "HELD='$(have apt-mark && apt-mark showhold | grep '^frr' | tr '\n' ' ' || true)'"
		echo "ENABLED='$(systemctl is-enabled frr.service 2>/dev/null || true)'"
	} >"$SAVE/state"
	{ ip route show table all && ip -6 route show table all && ip rule; } >"$SAVE/routes.txt" 2>/dev/null || true
	[ $OLD = packages ] || return 0
	# Settings outside of /etc/frr go with the packages.
	for n in $(echo "$OLD_PKGS" | cut -d ' ' -f 1); do
		case $FORMAT in
		deb) dpkg-query -W -f '${Conffiles}\n' "$n" ;;
		rpm) rpm -qc "$n" ;;
		esac
	done | awk '$1 ~ "^/" && $1 !~ "^/etc/frr/" { print $1 }' | while read -r p; do
		[ ! -f "$p" ] || cp -p --parents "$p" "$SAVE/files"
	done
	# For the way back. The repository may have only a newer version by now. dnf deletes
	# what it has downloaded after the next installation, so what is kept is a copy.
	mkdir "$WORK/old"
	set --
	while read -r n p; do
		case $FORMAT in
		deb)
			(cd "$SAVE/packages" && quiet apt-get -o APT::Sandbox::User=root download "$n=$p") ||
				cp "/var/cache/apt/archives/${n}_"*.deb "$SAVE/packages/" 2>/dev/null || true
			;;
		rpm) set -- "$@" "$n-$p" ;;
		arch) cp "/var/cache/pacman/pkg/$n-$p-"*.pkg.tar.*[!g] "$SAVE/packages/" 2>/dev/null || true ;;
		esac
	done <<E
$OLD_PKGS
E
	if [ $# != 0 ]; then
		if have dnf; then
			quiet dnf download "$(no_excludes)" --destdir "$WORK/old" "$@" ||
				quiet dnf reinstall -y "$(no_excludes)" --downloadonly --downloaddir "$WORK/old" "$@" || true
		else
			quiet yum reinstall -y "$(no_excludes)" --downloadonly --downloaddir "$WORK/old" "$@" || true
		fi
		cp "$WORK/old/"*.rpm "$SAVE/packages/" 2>/dev/null || true
	fi
	# A repository may only have a newer version by now, and none has what somebody built.
	# Then the files have to do; packages of only some of them would not fit.
	if [ "$(find "$SAVE/packages" -type f | wc -l)" -lt "$(echo "$OLD_PKGS" | wc -l)" ]; then
		rm -f "$SAVE/packages/"*
	fi
	for p in $(echo "$OLD_PKGS" | cut -d ' ' -f 1); do
		case $FORMAT in
		deb) dpkg -L "$p" ;;
		rpm) rpm -ql "$p" ;;
		arch) pacman -Qlq "$p" ;;
		esac
	done | while read -r p; do
		if [ -L "$p" ] || [ -f "$p" ]; then echo "$p"; fi
	done >"$WORK/files"
	quiet tar -C / -cpzf "$SAVE/packages.tar.gz" -T "$WORK/files"
}

# Debian keeps the settings of a package that was removed, and /etc/frr/frr.conf is one
# of FRR's. Clearing up later, with `apt purge frr` or `apt purge '~c'`, would delete the
# configuration of the program that runs now, as well as /run/frr, and disable the
# service. So let the package manager forget FRR here, where nothing of that can happen.
forget_old() {
	local p names
	[ $FORMAT = deb ] || return 0
	names=$(dpkg-query -W -f '${Package} ${Status}\n' 'frr*' 2>/dev/null |
		sed -n 's/ [a-z]* ok config-files$//p' | grep -v '^frr-rust' || true)
	[ -n "$names" ] || return 0
	for p in $names; do
		p=/var/lib/dpkg/info/$p.postrm
		[ ! -e "$p" ] || printf '#!/bin/sh\nexit 0\n' >"$p"
	done
	# What else this script would do. An override with a user who is deleted some day would
	# stop dpkg from working at all.
	quiet dpkg-statoverride --remove /etc/frr || true
	# dpkg sees an empty /etc/frr, and all others the real one.
	# shellcheck disable=SC2016,SC2086
	if ! quiet unshare -m sh -c 'mount --make-rprivate / && mount -t tmpfs none /etc/frr && exec dpkg --purge "$@"' sh $names; then
		warn "The package manager still knows the settings of FRR. Do not purge the package frr: that"
		say "    would delete /etc/frr/frr.conf, which is in use."
		return 0
	fi
	quiet update-rc.d frr remove || true
}

# Move a file into the backup.
set_aside() {
	mkdir -p "$SAVE/files$(dirname "$1")"
	mv "$1" "$SAVE/files$1"
}

stop_old() {
	local u p
	# Killed, not stopped: FRR would remove its routes from the kernel. They stay until
	# the filters and policy routing of the new program work, which then withdraws them.
	for u in $UNITS; do
		quiet systemctl kill -s KILL "$u" || true
		quiet systemctl stop "$u" || true
		quiet systemctl reset-failed "$u" || true
		[ "$u" = frr.service ] || quiet systemctl disable "$u" || true
	done
	# All at once: watchfrr would start the others again.
	# shellcheck disable=SC2046
	kill -9 $(processes own | cut -d ' ' -f 1) 2>/dev/null || true
	sleep 1
	[ -z "$(processes own)" ] || die "FRR cannot be stopped"
	clear_run
}

# What processes leave in /run/frr has the owner of then, and FRR's zebra does not start
# if it finds such a file.
clear_run() {
	[ -d /run/frr ] || return 0
	find /run/frr -mindepth 1 -delete 2>/dev/null || true
	! id frr >/dev/null 2>&1 || chown frr:frr /run/frr
}

# The configuration at its place. Fails if it was there already.
put_config() {
	[ -s "$WORK/frr.conf" ] || return 1
	[ "$(cat "$WORK/frr.conf")" != "$(cat /etc/frr/frr.conf 2>/dev/null)" ] || return 1
	mkdir -p /etc/frr
	[ -e /etc/frr/frr.conf ] || (umask 027 && : >/etc/frr/frr.conf)
	cat "$WORK/frr.conf" >/etc/frr/frr.conf
}

main_pid() { systemctl show -p MainPID frr.service | cut -d = -f 2; }

replace_frr() {
	local f before
	before=$(main_pid)
	if [ $OLD != none ]; then
		step "Stopping FRR; its routes stay in the kernel until the new program has started"
		stop_old
		# These would take precedence over what the package brings.
		for f in /etc/systemd/system/frr.service /etc/systemd/system/frr.service.d $OLD_FILES; do
			if [ -e "$f" ] || [ -L "$f" ]; then
				case $f in *.d) warn "Settings for FRR's service are not taken over: $f" ;; esac
				set_aside "$f"
			fi
		done
		for f in /usr/lib/systemd/system/frr.service /lib/systemd/system/frr.service; do
			if [ -f "$f" ] && ! owned "$f"; then set_aside "$f"; fi
		done
		quiet systemctl daemon-reload || true
		put_config || true
	fi
	step "Installing frr-rust $NEW"
	packages_swap install "$(echo "$OLD_PKGS" | cut -d ' ' -f 1)" "$PKG" || die "the package cannot be installed (see $LOG)"
	[ $FORMAT != rpm ] || rpm_leftover "$(old_packages | cut -d ' ' -f 1)"
	if [ "$(packages frr-rust | sed -n 's/^frr-rust //p')" != "$NEW" ] || { [ $OLD = packages ] && [ -n "$(old_packages)" ]; }; then
		die "the package has not been installed (see $LOG)"
	fi
	forget_old

	step "Starting"
	quiet systemctl daemon-reload || true
	quiet systemctl unmask frr.service || true
	quiet systemctl enable frr.service || true
	# When a package of FRR goes, its configuration may go with it, or be renamed.
	if { [ $OLD != none ] && put_config; } || [ "$(main_pid)" = "$before" ] || ! systemctl -q is-active frr.service; then
		quiet systemctl restart frr.service || die "the service does not start; the journal says why: journalctl -u frr"
	fi
	sleep 2
	systemctl -q is-active frr.service || die "the service does not stay up; the journal says why: journalctl -u frr"
	quiet timeout 60 vtysh -c 'show version' || die "the program does not answer"
}

report() {
	local i=0 lost
	say "    $(timeout 60 vtysh -c 'show version' </dev/null | head -n 1)"
	if [ -s "$WORK/sessions" ]; then
		step "Waiting for the $(wc -l <"$WORK/sessions") neighbors that had a BGP session"
		while
			sessions >"$WORK/now"
			lost=$(comm -23 "$WORK/sessions" "$WORK/now")
			[ -n "$lost" ] && [ $i -lt 60 ]
		do
			i=$((i + 1))
			sleep 2
		done
		if [ -n "$lost" ]; then
			warn "Not back after two minutes:"
			echo "$lost" | indent
		else
			say "    All are back."
		fi
	fi
	step "Done. The command line is \"vtysh\", the service \"frr\"."
	if [ $OLD != none ]; then
		say "    FRR is saved in $SAVE. Back to it: install.sh --rollback"
	fi
}

### The way back

remove_new() {
	[ -n "$(packages frr-rust)" ] || return 0
	case $FORMAT in
	deb) quiet apt-get remove -y frr-rust || true ;;
	rpm) quiet rpm -e frr-rust || true ;;
	arch) quiet pacman -R --noconfirm frr-rust || true ;;
	esac
}

# From the backup $1.
restore_frr() {
	local save="$1" f p failed=''
	# shellcheck disable=SC1091
	. "$save/state"
	step "Bringing FRR back from $save"
	quiet systemctl stop frr.service || true
	if [ "$OLD" = packages ]; then
		set --
		for f in "$save/packages/"*; do [ ! -f "$f" ] || set -- "$@" "$f"; done
		# Nothing to do if it was not removed yet.
		if [ $# != 0 ] && [ "$(old_packages)" != "$OLD_PKGS" ]; then
			# Without a repository apt may refuse, though it has the files.
			packages_swap install frr-rust "$@" ||
				{ [ $FORMAT = deb ] && quiet apt-get remove -y frr-rust && quiet dpkg -i "$@"; } || true
			[ $FORMAT != rpm ] || [ -z "$(old_packages)" ] || rpm_leftover "$(packages frr-rust | cut -d ' ' -f 1)"
		fi
		if [ -z "$(old_packages)" ]; then
			warn "FRR's packages are not available any more. Its files come back without them, so updates"
			say "    of the system do not include FRR."
			remove_new
			quiet tar -C / -xpzf "$save/packages.tar.gz" || failed=1
		fi
	else
		remove_new
	fi
	# shellcheck disable=SC2086
	[ -z "${HELD:-}" ] || quiet apt-mark hold $HELD || true
	# FRR started by its package has read a configuration that may not be its own.
	quiet systemctl stop frr.service || true
	clear_run
	(cd "$save/files" && find . -type f -o -type l) | while read -r f; do
		mkdir -p "$(dirname "/$f")"
		cp -a "$save/files/$f" "/$f"
	done
	if [ -d "$save/etc" ]; then
		if [ -d /etc/frr ]; then
			rm -rf "$save/etc.after"
			cp -a /etc/frr "$save/etc.after"
			# Not only overwritten: FRR ignores its other files if there is a frr.conf.
			find /etc/frr -mindepth 1 -delete
		fi
		mkdir -p "$CONF_DIR"
		cp -a "$save/etc/." "$CONF_DIR/"
	fi
	# `hostname` in the configuration has changed it.
	if [ "$(uname -n)" != "$HOST" ]; then
		echo "$HOST" >/proc/sys/kernel/hostname || true
		[ ! -e "$save/hostname" ] || cat "$save/hostname" >/etc/hostname || true
	fi
	quiet systemctl daemon-reload || true
	[ "$ENABLED" != enabled ] || quiet systemctl enable frr.service || true
	for p in $UNITS; do
		[ "$p" = frr.service ] || quiet systemctl enable "$p" || true
		quiet systemctl restart "$p" || failed=1
	done
	if [ -z "$UNITS" ] && [ -n "$WAS_RUNNING" ]; then
		warn "FRR was not started by systemd. Start it as before."
	fi
	[ -z "$failed" ] || return 1
	mv "$save/state" "$save/state.done"
	say "    FRR is as it was before."
}

rollback() {
	local s f
	# The newest. Going back a second time needs another replacement first.
	# shellcheck disable=SC2012
	s=$(ls -d "$BACKUPS"/*/state 2>/dev/null | tail -n 1)
	[ -n "$s" ] || die "no FRR has been replaced here"
	[ -n "$(packages frr-rust)" ] || die "frr-rust is not installed"
	s=${s%/state}
	say "FRR from $s comes back, with the configuration of then. What has been configured since"
	say "is kept in $s/etc.after."
	confirm
	# Libraries that only FRR needed may have been cleared up since.
	set --
	for f in "$s/packages/"*; do [ ! -f "$f" ] || set -- "$@" "$f"; done
	if [ $# != 0 ] && [ -z "$FORCE" ] && ! packages_swap fetch frr-rust "$@"; then
		die "FRR cannot be installed now, perhaps for want of a library that has to be downloaded (see $LOG). Nothing has been changed; --force tries it nevertheless."
	fi
	trap '' HUP INT PIPE
	restore_frr "$s" || die "FRR has not come back completely"
}

at_exit() {
	local r=$?
	trap - EXIT
	if [ -n "$CRITICAL" ]; then
		CRITICAL=
		set +e
		journalctl -u frr.service -n 30 --no-pager >>"$LOG" 2>&1
		if [ $OLD != none ]; then
			restore_frr "$SAVE" || say "error: FRR has not come back completely"
		fi
		r=1
	fi
	rm -rf "$WORK"
	exit $r
}

main() {
	local version='' check='' back=''
	FROM='' YES='' FORCE='' USE_RUNNING='' REJECTED='' CRITICAL=''
	while [ $# -gt 0 ]; do
		case $1 in
		-y | --yes) YES=1 ;;
		--check) check=1 ;;
		--rollback) back=1 ;;
		--use-running) USE_RUNNING=1 ;;
		--force) FORCE=1 ;;
		--version | --from)
			[ $# -ge 2 ] || { echo "$1 needs a value" >&2 && exit 2; }
			if [ "$1" = --from ]; then FROM=${2%/}; else version=${2#v}; fi
			shift
			;;
		-h | --help)
			usage
			exit
			;;
		*)
			usage >&2
			exit 2
			;;
		esac
		shift
	done
	# Programs are asked for text that is read here, and sort and comm have to agree.
	export LC_ALL=C
	PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin
	[ "$(id -u)" = 0 ] || { echo "error: this needs root, for example with sudo" >&2 && exit 1; }
	case $FROM in
	'')
		FROM=https://github.com/$REPO/releases/latest/download
		[ -z "$version" ] || FROM=https://github.com/$REPO/releases/download/v$version
		;;
	*://*) ;;
	*) FROM=$(cd "$FROM" && pwd) ;;
	esac
	echo "--- $(date)" >>"$LOG"
	# Programs may not be started from /tmp everywhere.
	WORK=$(mktemp -d /var/cache/frr-rust.XXXXXX)
	chmod 755 "$WORK"
	trap at_exit EXIT
	trap 'exit 1' HUP INT TERM

	detect_system
	if [ -n "$back" ]; then
		rollback
		exit
	fi
	detect_frr
	if [ $OLD != none ]; then
		collect_config
	else
		CONF_DIR=/etc/frr
		: >"$WORK/frr.conf"
		[ ! -e /etc/frr/frr.conf ] || cat /etc/frr/frr.conf >"$WORK/frr.conf"
	fi
	check_kernel "$WORK/frr.conf"
	[ $OLD = none ] || check_habits
	get_package
	if [ "$OWN" = "$NEW" ] && [ $OLD = none ] && [ -z "$FORCE" ]; then
		step "frr-rust $NEW is installed already."
		quiet systemctl enable frr.service || true
		systemctl -q is-active frr.service || systemctl start frr.service
		exit 0
	fi
	try_config
	if [ -n "$REJECTED" ] && [ -z "$FORCE" ]; then
		die "nothing has been changed. Change these statements, or go on without them: --force"
	fi
	if [ -n "$check" ]; then
		step "This would install $NEW$([ $OLD = none ] || echo " in the place of FRR"). Nothing has been changed."
		exit 0
	fi
	if [ $OLD != none ]; then
		say ""
		say "FRR will be replaced. Sessions with neighbors are interrupted meanwhile."
		confirm
	fi

	step "Getting what the package needs"
	if ! packages_swap fetch "$(echo "$OLD_PKGS" | cut -d ' ' -f 1)" "$PKG"; then
		[ $FORMAT != deb ] || quiet apt-get update || true
		packages_swap fetch "$(echo "$OLD_PKGS" | cut -d ' ' -f 1)" "$PKG" ||
			die "the package cannot be installed here (see $LOG). Nothing has been changed."
	fi
	SAVE=$BACKUPS/$(date +%Y%m%d-%H%M%S)
	: >"$WORK/sessions"
	if [ $OLD != none ]; then
		sessions >"$WORK/sessions"
		backup
	fi
	# From here on it is finished, also without the terminal, or undone.
	CRITICAL=1
	trap '' HUP INT PIPE
	replace_frr
	CRITICAL=
	report
}

# All of it has arrived when this line has.
main "$@"
