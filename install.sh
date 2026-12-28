#!/bin/sh
# Installs the newest release of frr-rust: in the place of FRR if that is there, or as an
# upgrade of the one that is installed, without interrupting the protocols. The packages
# have this script as frr-upgrade, for the latter.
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
#     frr-rust_VERSION-N_DISTRO_ARCH.deb    frr-rust_10.7.1-1_debian13_amd64.deb
#     frr-rust-VERSION-N.DISTRO.ARCH.rpm    frr-rust-10.7.1-1.el7.x86_64.rpm
#     frr-rust-VERSION-N-ARCH.pkg.tar.zst   frr-rust-10.7.1-1-x86_64.pkg.tar.zst
#   N counts the packages of the same release. Without DISTRO (and what separates it) a
#   package is for all that use its format. The script takes the package for the newest
#   DISTRO that is not newer than the system.
# - VERSION is that of the FRR which has the same features, 10.7.1, and that of our second
#   revision of it is 10.7.1-2, of which the first package is frr-rust_10.7.1-2-1_amd64.deb.
#   The names have it in this way; in the package it is another where no hyphen is allowed
#   (see release_of below and packaging/package.sh).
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
# Our packages: the one that is installed, and the one before.
KEPT=$BACKUPS/packages
# Who installs a package now and does the rest itself; see packaging/setup.sh.
LOCK=/run/frr-upgrade.pid
LOG=/var/log/frr-rust-install.log
DAEMONS="watchfrr mgmtd zebra staticd bgpd ospfd ospf6d isisd fabricd ripd ripngd eigrpd babeld"
DAEMONS="$DAEMONS ldpd bfdd pimd pim6d nhrpd vrrpd pbrd pathd sharpd"

usage() {
	if [ -n "$UPGRADE" ]; then
		cat <<'E'
Usage: frr-upgrade [options]
Installs the newest release of frr-rust in the place of the one that is here, while the
protocols go on: neighbors keep their sessions, and packets are forwarded. Only processes
whose code has changed are replaced, one after the other, and each hands over its
connections and all that it knows. If anything fails, the version from before goes on.

  --check          tell what there is and what would be done, and change nothing
  --version X      this release instead of the newest one; it can be an older one
  --from PLACE     take SHA256SUMS and the packages from this directory or URL, for
                   machines that cannot reach GitHub
  --restart        do not ask if one of the versions cannot hand over: then the service is
                   restarted, which interrupts the sessions with neighbors
  --force          go on although parts of the configuration are not accepted, or although
                   this version is already installed

What /etc/default/frr-upgrade sets is used every time, for example
FROM=https://mirror.example.net/frr-rust or https_proxy=http://proxy.example.net:3128
E
		return
	fi
	cat <<'E'
Usage: install.sh [options]
Installs the newest release of frr-rust. FRR, from packages or built from its source,
is uninstalled: its configuration is tried out first and stays, its routes stay
in the kernel until the new program has started and withdraws them, and FRR comes back
by itself if it does not start. An older frr-rust is upgraded, without interrupting the
protocols: see frr-upgrade --help, which it brings along.

  --check          tell what is here and what would be done, and change nothing
  -y, --yes        replace FRR, or restart an old frr-rust, without asking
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
quiet() { $APART "$@" >>"$LOG" 2>&1 </dev/null; }
# From here on it is finished, also without the terminal, or undone. The programs that are
# called get no Ctrl-C at all: parts of apt end at one even if they should not.
no_break() {
	trap '' HUP INT QUIT PIPE
	APART=setsid
}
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

# The release that a package of version $1 has: 10.7.1-2 for 10.7.1-2-1 of a deb and for
# 10.7.1_2-1 of the others, whose versions have no hyphen, and 10.7.1 for 10.7.1-1.
release_of() { echo "${1%-*}" | tr _ -; }

# Installed packages as lines "NAME VERSION", for names that begin with $1.
packages() {
	case $FORMAT in
	deb) dpkg-query -W -f '${Package} ${Version} ${Status}\n' "$1*" 2>/dev/null | sed -n 's/ [a-z]* ok installed$//p' ;;
	rpm) rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' "$1*" ;;
	arch) pacman -Q | grep "^$1" || true ;;
	esac
}

# The version of ours that is installed. After an interruption rpm has two, and dpkg none.
installed() { packages frr-rust | sed -n 's/^frr-rust //p'; }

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
	local d f p v
	OLD_PKGS=$(old_packages)
	# Of two that which runs, or else the older one.
	OWN=
	for v in $(installed | sort -V); do
		if [ -z "$OWN" ] || [ "$(release_of "$v")" = "$(running)" ]; then OWN=$v; fi
	done
	if [ -z "$OWN" ] && [ $FORMAT = deb ]; then
		OWN=$(dpkg-query -W -f '${Status} ${Version}\n' frr-rust 2>/dev/null | sed -n '/ config-files \| not-installed /d; s/.* //p')
	fi
	WAS=$(release_of "$OWN")
	INCOMPLETE=
	if [ "$(installed)" != "$OWN" ]; then INCOMPLETE=1; fi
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
	if [ -n "$OWN" ] && [ -z "$RUNNING" ]; then OLD_FILES=; fi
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
	# With frr-rust it would only be confusing.
	none) [ -n "$OWN" ] || say "FRR:      not installed" ;;
	esac
	if [ -n "$OWN" ]; then
		v=$(running)
		case ${v:-$(active && echo active)} in
		"$WAS") v="and runs" ;;
		'') v="and does not run" ;;
		active) v="and has been started, but does not answer" ;;
		*) v="but $v runs" ;;
		esac
		say "frr-rust: $WAS is installed $v${INCOMPLETE:+. Its installation was interrupted}"
	fi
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

# Defaults of FRR, which its configuration does not show, that are not those of frr-rust. For
# each that matters to the configuration $1: a line that begins with "=", and the statements
# that bring it back. The README has a table of all, under "Differences in behavior".
hidden_defaults() {
	awk '
	function add(t) { out = out t "\n" }
	# A section can be there several times.
	function number(list, seen, n, what) { if (!(what in seen)) { seen[what] = n + 1; list[n + 1] = what } return seen[what] }
	{ sub(/\r$/, ""); sub(/^[ \t]+/, "") }
	/^[!#]/ || NF == 0 { next }
	/^frr defaults datacenter/ { dc = 1 }
	/^(no )?log unique-id/ { ids = 1 }
	/^log (syslog|file|stdout)/ { logs = 1 }
	/^(no )?autorp discovery/ { autorp = 1 }
	/^ip pim( |$)/ && $3 !~ /^(rp|register|join|spt|ecmp|keep|packets|ssm)/ { pim = 1 }

	# Which section this is in.
	/^(router|interface|vrf|route-map|segment-routing|bfd|mpls ldp|line vty|key chain|pbr-map|nexthop-group|rpki)( |$)/ {
		sect = $1; af = loc = ""; s = 0
		if ($1 == "router" && $2 == "bgp") { sect = "bgp"; s = number(b, bs, nb, $0); if (s > nb) { nb = s; asn[s] = $3; v4[s] = 1 } }
		if ($1 == "router" && $2 ~ /^ospf6?$/) { sect = "ospf"; s = number(o, os, no, $0); if (s > no) no = s }
		if ($1 == "vrf") { s = number(vrf, vs, nv, $2); if (s > nv) nv = s }
		next
	}
	/^exit-address-family/ { af = ""; next }
	/^(no )?ip nht resolve-via-default/ { nht[sect == "vrf" ? s : 0, 4] = 1; next }
	/^(no )?ipv6 nht resolve-via-default/ { nht[sect == "vrf" ? s : 0, 6] = 1; next }
	sect == "ospf" && /^(no )?log-adjacency-changes/ { adj[s] = 1 }

	/^locator / && sect == "segment-routing" { loc = $2; l = number(locs, ls, nl, loc); if (l > nl) nl = l; next }
	loc != "" && $1 == "prefix" { pfx[l] = /block-len/ ? "" : $2 }
	loc != "" && /^behavior usid/ { usid[l] = 1 }

	sect != "bgp" { next }
	/^address-family / { af = $2 " " $3; if ($3 == "") af = $2 " unicast"; next }
	/^no bgp default ipv4-unicast/ { v4[s] = 0 }
	/^(no )?maximum-paths/ { mp[s, af == "" ? "ipv4 unicast" : af, /ibgp/ ? "i" : "e"] = 1 }
	/^no neighbor [^ ]+ flowspec-validation/ { fine[s, af, $3] = 1 }
	/^bgp listen range/ { nbrs[s] += 100 }
	/^neighbor / {
		if (!((s, $2) in known) && !/ peer-group$/) { known[s, $2] = 1; nbrs[s]++ }
		for (i = 3; i < NF; i++) {
			if ($i == "remote-as") as[s, $2] = $(i + 1)
			else if ($i == "peer-group") group[s, $2] = $(i + 1)
		}
		if ($3 == "activate") {
			active[s, af] = 1
			if (af ~ /flowspec/) { f[++nf] = $2; fb[nf] = s; fa[nf] = af }
		}
	}

	END {
		split("ipv4 unicast,ipv6 unicast", fam, ",")
		# Neighbors of another AS whose Flowspec rules count.
		last = ""
		for (i = 1; i <= nf; i++) {
			n = fb[i]; a = as[n, f[i]]
			if (a == "") a = as[n, group[n, f[i]]]
			if (a == "internal" || a == asn[n] || ((n, fa[i], f[i]) in fine)) continue
			if (last == "") add("=Flowspec rules from these neighbors of another AS are validated; FRR takes all")
			if (last != n) add(b[n])
			if (last != n || fa[i] != lastaf) add(" address-family " fa[i])
			add("  no neighbor " f[i] " flowspec-validation")
			last = n; lastaf = fa[i]
		}
		if (dc) {
			t = ""
			for (i = 0; i <= nv; i++) {
				s = ""
				if (!((i, 4) in nht)) s = s (i ? " " : "") "ip nht resolve-via-default\n"
				if (!((i, 6) in nht)) s = s (i ? " " : "") "ipv6 nht resolve-via-default\n"
				if (s != "") t = t (i ? "vrf " vrf[i] "\n" : "") s
			}
			if (t != "") { add("=Next hops are not looked up through the default route; FRR does that"); out = out t }
			t = ""
			for (i = 1; i <= no; i++) if (!(i in adj)) t = t o[i] "\n log-adjacency-changes\n"
			if (t != "") { add("=OSPF does not log the changes of its neighbors; FRR does"); out = out t }
		}
		srv6 = ""
		for (l = 1; l <= nl; l++) if (usid[l] && pfx[l] ~ /\/48$/) srv6 = srv6 "  locator " locs[l] "\n   prefix " pfx[l] " block-len 24 node-len 24\n"
		if (srv6 != "") { add("=uSID locators with /48 have a block of 32 and a node of 16 bits; in FRR it is 24 and 24"); out = out "segment-routing\n srv6\n  locators\n"; gsub(/\n  /, "\n   ", srv6); out = out " " srv6 }
		t = ""
		for (n = 1; n <= nb; n++) {
			# With fewer there are hardly as many paths.
			if (nbrs[n] <= 16) continue
			s = ""
			for (k = 1; k <= 2; k++) {
				if (!((n, fam[k]) in active) && !(k == 1 && v4[n])) continue
				m = ""
				if (!((n, fam[k], "e") in mp)) m = m "  maximum-paths 256\n"
				if (!((n, fam[k], "i") in mp)) m = m "  maximum-paths ibgp 256\n"
				if (m != "") s = s " address-family " fam[k] "\n" m
			}
			if (s != "") t = t b[n] "\n" s
		}
		if (t != "") { add("=BGP uses up to 16 equal paths to a destination; FRR up to 256"); out = out t }
		if (pim && !autorp) { add("=PIM learns RPs from Auto-RP; FRR does not"); add("router pim"); add(" no autorp discovery") }
		if (logs && !ids) { add("=Messages in the log have no ID such as [XXXXX-XXXXX]; in FRR they have"); add("log unique-id") }
		printf "%s", out
	}' "$1"
}

# Shown before FRR is replaced, and once more at the end.
show_hidden() {
	local l n s='s are'
	n=$(grep -c '^=' "$WORK/hidden") || {
		if [ -z "${1:-}" ]; then
			step "None of the defaults that FRR does not show has to be written out for this configuration."
			say "    \"neighbor X send-community all\", for example, is on here as well."
		fi
		return 0
	}
	[ "$n" != 1 ] || s=' is'
	step "IMPORTANT: $n default$s different from FRR, whose configuration does not show it"
	say "    To keep what FRR does, write these statements out. They are not added by themselves."
	say "    All else that is on by default in FRR is on here as well and needs no statement, for"
	say "    example \"neighbor X send-community all\"."
	while IFS= read -r l; do
		case $l in
		=*) warn "${l#=}:" ;;
		*) say "        $l" ;;
		esac
	done <"$WORK/hidden"
	[ -z "${1:-}" ] || say "    Enter them in \"vtysh\", after \"configure terminal\"."
	say "    Timers that differ: https://github.com/$REPO#differences-in-behavior"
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
	if grep -Eq '^(password |[[:space:]]*no login)' "$WORK/frr.conf"; then
		warn "Telnet to the ports 2601 to 2623 is off here. The option \"-P frr\" of the program turns it on"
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

# The file $2 of the release $1, into the directory $3.
fetch() {
	case $1 in
	/*) cp "$1/$2" "$3/$2" ;;
	*)
		if have curl; then
			curl -fsSL --retry 3 --connect-timeout 20 --speed-limit 1000 --speed-time 30 -o "$3/$2" "$1/$2"
		elif have wget; then
			wget -q -t 3 -T 20 -O "$3/$2" "$1/$2"
		else
			die "curl or wget is needed"
		fi
		;;
	esac 2>>"$LOG"
}

# Of the names on standard input the best for this system, and of version $1 if that is given.
choose() {
	local n v tag dist
	while read -r n; do
		case $FORMAT:$n in
		deb:frr-rust_*_"$ARCH".deb)
			tag=${n#frr-rust_} tag=${tag%_"$ARCH".deb} v=${tag%%_*}
			case $tag in *_*) tag=${tag#*_} ;; *) tag= ;; esac
			;;
		rpm:frr-rust-[0-9]*."$ARCH".rpm)
			v=${n#frr-rust-} tag=${n%."$ARCH".rpm} tag=${tag##*-}
			case $tag in *.*) tag=${tag#*.} ;; *) tag= ;; esac
			;;
		arch:frr-rust-[0-9]*-"$ARCH".pkg.tar.*) v=${n#frr-rust-} v=${v%-"$ARCH"*} tag= ;;
		*) continue ;;
		esac
		v=$(release_of "$v")
		[ -z "$1" ] || [ "$v" = "$1" ] || continue
		dist=${tag%%[0-9]*} tag=${tag#"${tag%%[0-9]*}"} tag=${tag%%[!0-9.]*}
		if [ -z "$dist" ]; then
			echo "0 $v $n"
		elif [ "$dist" = "$DIST" ] && at_least "$DISTVER" "$tag"; then
			echo "$tag $v $n"
		fi
	done | sort -V | tail -n 1 | cut -d ' ' -f 3
}

version_of() {
	case $FORMAT in
	deb) dpkg-deb -f "$1" Version ;;
	rpm) rpm -qp --nosignature --qf '%{VERSION}-%{RELEASE}' "$1" ;;
	arch) pacman -Qp "$1" | cut -d ' ' -f 2 ;;
	esac 2>>"$LOG"
}

# The files that the list $1 has.
names() { sed -n 's/^[0-9a-f]\{64\} [ *]//p' "$1"; }

# The package for this system of the release $1, into the directory $2, of version $3 if that
# is given. It is $GOT then, or $FAULT says why there is none.
get() {
	local n sum
	mkdir "$2"
	FAULT="there is no release here, or it cannot be reached (see $LOG)"
	fetch "$1" SHA256SUMS "$2" || return 1
	FAULT="what is there as SHA256SUMS is something else, perhaps a page of a proxy or a login"
	[ -n "$(names "$2/SHA256SUMS")" ] || return 1
	n=$(names "$2/SHA256SUMS" | choose "$3")
	FAULT="none of its packages is${3:+ version $3 and} for $DIST${DISTVER#0} $ARCH"
	[ -n "$n" ] || return 1
	FAULT="cannot download $n (see $LOG)"
	fetch "$1" "$n" "$2" || return 1
	sum=$(sha256sum "$2/$n" | cut -d ' ' -f 1)
	FAULT="$n is damaged: its checksum is wrong"
	grep -q "^$sum [ *]$n\$" "$2/SHA256SUMS" || return 1
	GOT=$2/$n
}

get_package() {
	step "Looking for a package in $FROM"
	if ! get "$FROM" "$WORK/pkg" "$version"; then
		if [ -n "$version" ] && [ "$FROM" = "$from" ]; then
			# The place that is always used can have the newest one only.
			warn "$FAULT"
			rm -rf "$WORK/pkg"
			FROM=https://github.com/$REPO/releases/download/v$version from=
			get_package
			return
		fi
		case $FAULT in none*) names "$WORK/pkg/SHA256SUMS" | indent ;; esac
		die "$FAULT"
	fi
	PKG=$GOT
	NEW=$(version_of "$PKG")
	WILL=$(release_of "$NEW")
	say "    ${PKG##*/}"
}

# Unpack the new package, to try its program: $NEWFRR, or nothing if it does not run here.
unpack() {
	local t="$WORK/new" r=0
	mkdir "$t"
	case $FORMAT in
	deb) quiet dpkg-deb -x "$PKG" "$t" || r=$? ;;
	rpm) quiet rpm --root "$t" -i --nodeps --noscripts --nosignature "$PKG" || true ;;
	arch) quiet bsdtar -xf "$PKG" -C "$t" || r=$? ;;
	esac
	[ $r = 0 ] || die "the package cannot be unpacked, perhaps for want of room in /var/cache (see $LOG)"
	NEWFRR=$t/usr/sbin/frr
	# Where the two directories are one, a package may only name this one.
	[ -e "$NEWFRR" ] || NEWFRR=$t/usr/bin/frr
	if ! quiet "$NEWFRR" -l; then
		NEWFRR=
		warn "The new program cannot be tried out yet, perhaps for want of a library (see $LOG)"
	fi
}

# Let the new program read the configuration, before anything is changed.
try_config() {
	local r=0
	[ -s "$WORK/frr.conf" ] && [ -n "$NEWFRR" ] || return 0
	step "Trying the configuration out with the new program"
	"$NEWFRR" -C -f "$WORK/frr.conf" >"$WORK/rejected" 2>&1 </dev/null || r=$?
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

# Also with what the package manager has said last about an error.
die_package() {
	tail -n 20 "$LOG" | grep -E '^ *(E|[Ee]rror|dpkg)[: ]|held by|more space' | uniq | tail -n 3 | indent
	die "$@"
}

# Install packages $3... in the place of $2. With the mode `fetch` it only gets what is
# needed for that and finds out whether it can be done; `install` does it, if possible
# with what is there already: the network may depend on the router.
packages_swap() {
	local mode="$1"
	shift
	case $mode in
	fetch) swap fetch "$@" ;;
	# apt takes no file with --no-download, and what `fetch` has got without being told.
	install) { [ $FORMAT != deb ] && swap offline "$@"; } || swap online "$@" ;;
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
		quiet apt-get install -y $flags --reinstall --allow-downgrades --allow-change-held-packages \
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
		if [ "$mode" = fetch ]; then
			# It does not wait for another one, and this file stays after a power cut.
			[ -e /var/lib/pacman/db.lck ] || return 0
			echo "error: /var/lib/pacman/db.lck is there: pacman runs, or it was interrupted and this file has to be removed" >>"$LOG"
			return 1
		fi
		# --noconfirm would decline to remove what is in conflict.
		yes 2>/dev/null | $APART pacman -U "$@" >>"$LOG" 2>&1
		;;
	esac
}

# What a package manager has left that was killed in the middle, or by a power cut.
finish_packages() {
	local conf=/var/lib/rpm-state/frr-rust/frr.conf
	# dpkg does nothing else before this.
	if [ $FORMAT = deb ] && [ -n "$(ls /var/lib/dpkg/updates 2>/dev/null)" ]; then
		step "Finishing what the package manager was interrupted in"
		quiet dpkg --configure -a --force-confold || true
	fi
	# With older packages of FRR its configuration goes too; see packaging/scripts.
	if [ $FORMAT = rpm ] && [ -e $conf ] && [ ! -e /etc/frr/frr.conf ]; then
		step "Bringing back /etc/frr/frr.conf, which the package manager was interrupted in"
		mkdir -p /etc/frr
		(umask 077 && cat $conf >/etc/frr/frr.conf)
	fi
}

# rpm keeps a package whose script for the removal fails, though the one that takes its
# place is there by then.
rpm_leftover() {
	# shellcheck disable=SC2086
	[ -z "$1" ] || quiet rpm -e --noscripts --nodeps $1
}

### Replacing

# $1: another question.
confirm() {
	local a
	[ -z "$YES" ] || return 0
	if ! (: >/dev/tty) 2>/dev/null; then
		die "there is no terminal to ask on. Add $OPTION to go on."
	fi
	printf '%s [y/N] ' "${1:-Go on?}" >/dev/tty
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
	step "Installing frr-rust $WILL"
	packages_swap install "$(echo "$OLD_PKGS" | cut -d ' ' -f 1)" "$PKG" || die_package "the package cannot be installed (see $LOG)"
	[ $FORMAT != rpm ] || rpm_leftover "$(old_packages | cut -d ' ' -f 1)"
	if [ "$(installed)" != "$NEW" ] || { [ $OLD = packages ] && [ -n "$(old_packages)" ]; }; then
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
	answers || die "the program does not answer"
}

report() {
	local i=0 lost
	# Nothing depends on what is left to do.
	trap 'i=60' INT
	say "    $(timeout 60 vtysh -c 'show version' </dev/null | head -n 1)"
	if [ -s "$WORK/sessions" ]; then
		step "Looking after the $(wc -l <"$WORK/sessions") neighbors that had a BGP session"
		while
			sessions >"$WORK/now"
			lost=$(comm -23 "$WORK/sessions" "$WORK/now")
			[ -n "$lost" ] && [ $i -lt 60 ]
		do
			i=$((i + 1))
			sleep 2 || true
		done
		if [ -n "$lost" ]; then
			warn "Not back yet:"
			echo "$lost" | indent
		else
			say "    All have one."
		fi
	fi
	step "Done. The command line is \"vtysh\", the service \"frr\"."
	if [ $OLD != none ]; then
		say "    FRR is saved in $SAVE. Back to it: install.sh --rollback"
		show_hidden after
	fi
}

### An older one of our own

# Keep the package $1 for the way back. There is never only a part of one.
store() {
	mkdir -p "$KEPT"
	chmod 700 "$BACKUPS"
	quiet cp "$1" "$KEPT/.new" && quiet sync "$KEPT/.new" && mv -f "$KEPT/.new" "$KEPT/${1##*/}" && return
	rm -f "$KEPT/.new"
	return 1
}

keep() {
	local f
	for f in "$KEPT"/*; do
		[ ! -f "$f" ] || [ "$f" = "$PREV" ] || rm -f "$f"
	done
	store "$PKG" || warn "There is no room in $KEPT for its package, which is needed for the way back at the next upgrade."
}

# The package of what is installed now: $PREV, or nothing if there is none any more.
get_previous() {
	local f
	PREV=
	for f in "$KEPT"/*; do
		if [ -f "$f" ] && [ "$(version_of "$f")" = "$OWN" ]; then PREV=$f; fi
	done
	[ -z "$PREV" ] || return 0
	step "Getting frr-rust $WAS too, for the way back"
	for f in "$FROM" "https://github.com/$REPO/releases/download/v$WAS"; do
		rm -rf "$WORK/previous"
		if get "$f" "$WORK/previous" "$WAS" && [ "$(version_of "$GOT")" = "$OWN" ] && store "$GOT"; then
			PREV=$KEPT/${GOT##*/}
			return
		fi
	done
	warn "It is not available. If the new version cannot take over, the old one goes on, but the"
	say "    next start of the service will be that of the new one."
}

# Also an older one.
install_own() {
	local v was held=
	v=$(version_of "$1")
	was=$(installed)
	! have apt-mark || held=$(apt-mark showhold frr-rust)
	packages_swap install "" "$1" || true
	[ -z "$held" ] || quiet apt-mark hold frr-rust || true
	# dnf and yum do nothing, without an error, if another build of the same version is there.
	[ "$(installed)" != "$v" ] || [ "$was$FORMAT" = "${v}rpm" ] || return 0
	case $FORMAT in
	# In the place of one that is there in part, apt takes no older one.
	deb) [ -z "$(installed)" ] && quiet dpkg -i --force-confold "$1" ;;
	rpm)
		# To the rpm of CentOS 7 its own files are a conflict otherwise.
		[ "$was" != "$v" ] || set -- --replacefiles "$1"
		quiet rpm -U --oldpackage --replacepkgs --nosignature "$@"
		;;
	*) return 1 ;;
	esac
}

# Also while it starts, which can take minutes: there are processes of the old program then.
active() {
	case $(systemctl is-active frr.service) in active | activating | reloading | refreshing) ;; *) return 1 ;; esac
}

# Run `frr upgrade` and show what it says. Its exit status is $STATUS.
go_over() {
	local l
	STATUS=0
	rm -f "$WORK/status"
	{ "$@" 2>&1 </dev/null || echo $? >"$WORK/status"; } | while IFS= read -r l; do
		case $l in
		# 1.0.0 runs, which has no such socket. What that means is said by those who call this.
		"frr upgrade: /"*"/main.sock: "* | "The version that runs "*"Restart it once"*) echo "$l" >>"$LOG" ;;
		*) say "    $l" ;;
		esac
	done
	[ ! -e "$WORK/status" ] || STATUS=$(cat "$WORK/status")
	# Without room for this file it is empty.
	STATUS=${STATUS:-1}
}

own_program() { if [ -x /usr/sbin/frr ]; then echo /usr/sbin/frr; else echo /usr/bin/frr; fi; }

# Not into the log, which can be full. With FRR_UPGRADE=1 vtysh answers the script of 10.7.1,
# which does not know release_of.
ask() { FRR_UPGRADE='' timeout 60 vtysh -c "$1" 2>/dev/null </dev/null; }
# The version that runs.
running() { ask 'show version' | sed -n '1s/^frr-rust \([^ ]*\).*/\1/p'; }
answers() { [ -n "$(running)" ]; }

restart_own() {
	step "Restarting the service"
	# systemd refuses another start after some of a program that ends at once.
	quiet systemctl reset-failed frr.service || true
	quiet systemctl restart frr.service && sleep 2 && answers
}

# After a failure: what is installed and runs is the version from before.
back_own() {
	local i=0 v runs=
	if [ -n "$PREV" ]; then
		step "Installing frr-rust $WAS again"
		install_own "$PREV" || warn "This has failed (see $LOG)."
	fi
	v=$(installed)
	if [ -n "$RUNS" ]; then
		# One that goes on is not restarted, whose sessions work: a large configuration can keep it busy.
		answers || { [ "$(main_pid)" != "$MAIN" ] && restart_own; } || warn "The service does not answer; the journal may say why: journalctl -u frr"
		# The main process may have gone on with what was broken off here.
		while [ $i -lt 150 ] && ask 'show upgrade' | grep -Eq ': (Going |The new program is being checked)'; do
			i=$((i + 1))
			sleep 2
		done
		runs=$(running)
		if [ "$v" = "$OWN" ] && [ "$runs" != "$WAS" ] && { active || [ -n "$runs" ]; }; then
			step "Going back to it"
			go_over "$(own_program)" upgrade
			if [ "$STATUS" = 0 ]; then runs=$WAS; else runs=$(running); fi
		fi
	fi
	v=${v:+$(release_of "$v")}
	if [ "$v" != "$WAS" ] || [ "${runs:-$v}" != "$v" ]; then
		warn "The package that is installed now is ${v:-damaged}: the next start of the service will be that of"
		say "    its program. Install the right one before: frr-upgrade --version $WAS, or --from PLACE"
	fi
	case ${RUNS:+1}:$runs in
	1:"$WAS") say "frr-rust $WAS goes on as before. What went wrong is in $LOG" ;;
	1:?*) say "frr-rust $runs runs. What went wrong is in $LOG" ;;
	*) say "The service does not $([ -z "$RUNS" ] || ! active && echo run || echo answer). What went wrong is in $LOG" ;;
	esac
}

upgrade_own() {
	local restart='' runs
	RUNS=
	if active; then RUNS=1; elif answers; then RUNS=by-hand; fi
	if [ -n "$RUNS" ] && [ -n "$NEWFRR" ]; then
		# An old release knows nothing of this.
		if quiet "$NEWFRR" --codes; then
			step "Asking the version that runs whether it can hand over to the new one"
			go_over "$NEWFRR" upgrade --check
		else
			STATUS=2
		fi
		case $STATUS in
		0) ;;
		# Something is configured that the new one does not know.
		1) if [ -n "$FORCE" ]; then restart=1; else die "nothing has been changed"; fi ;;
		*)
			# systemd starts it again and again: the new one next.
			if [ "$STATUS" = 4 ] && ! systemctl -q is-active frr.service; then RUNS=; else restart=1; fi
			;;
		esac
	fi
	if [ -n "$restart" ]; then
		[ $RUNS = 1 ] || die "the version that runs cannot hand over to frr-rust $WILL, and it was not started by systemd. End it first."
		step "The service has to be restarted this time"
		runs=$(running)
		case $STATUS in
		1) say "    The new version cannot take over, for the reason above." ;;
		2) say "    Only 10.7.1 and later versions can take over while the protocols work." ;;
		3)
			say "    This is no error: frr-rust ${runs:-$WAS}, which runs now, cannot hand over to another version."
			say "    10.7.1 and later versions can, so the next upgrade needs no restart."
			;;
		*) say "    The version that runs does not answer, and so it cannot hand over." ;;
		esac
		say "    Sessions with neighbors go down once and come back; their routes are missing until then."
	fi
	if [ -n "$CHECK" ]; then
		step "This would install $WILL in the place of $WAS${restart:+ and restart the service}. Nothing has been changed."
		return
	fi
	[ -z "$restart" ] || confirm "Install frr-rust $WILL and restart the service?"

	step "Getting what the package needs"
	if ! packages_swap fetch "" "$PKG"; then
		[ $FORMAT != deb ] || quiet apt-get update || true
		packages_swap fetch "" "$PKG" || [ -n "$INCOMPLETE" ] || die_package "the package cannot be installed here (see $LOG). Nothing has been changed."
	fi
	get_previous
	: >"$WORK/sessions"
	# All this has taken a while.
	if [ -n "$RUNS" ] && ! active && ! answers; then
		warn "The service has been stopped meanwhile, and stays so."
		RUNS='' restart=''
	fi
	[ -z "$RUNS" ] || sessions >"$WORK/sessions"
	MAIN=$(main_pid)
	CRITICAL=own
	no_break
	step "Installing frr-rust $WILL"
	install_own "$PKG" || die_package "the package cannot be installed (see $LOG)"
	quiet systemctl daemon-reload || true
	if [ -n "$RUNS" ] && [ -z "$restart" ]; then
		step "Going over to it"
		go_over "$(own_program)" upgrade
		case $STATUS in
		0) ;;
		2 | 3)
			# Only known now if the new program could not be tried out.
			[ -n "$YES" ] && [ $RUNS = 1 ] || die "frr-rust $WAS cannot hand over to it. With $OPTION the service is restarted instead."
			restart=1
			;;
		*)
			# Stopped by somebody just now, it stays so.
			if [ "$STATUS" = 4 ] && ! active; then RUNS=; else die "frr-rust $WILL has not taken over"; fi
			;;
		esac
	fi
	# The scripts of an old release may have done it already.
	if [ -n "$restart" ] && { [ "$(main_pid)" = "$MAIN" ] || ! answers; }; then
		restart_own || die "the service does not start; the journal says why: journalctl -u frr"
	fi
	CRITICAL=
	keep
	# One that was interrupted at the first installation has started it now.
	if [ -n "$RUNS" ] || answers; then
		case $(running) in
		'' | "$WILL") ;;
		*) warn "Another version runs than the one that is installed. To go over to it: frr upgrade" ;;
		esac
		report
	else
		step "frr-rust $WILL is installed. The service does not run, as before."
	fi
}

# The right version is installed. It may not be the one that runs.
same() {
	step "frr-rust $WAS is installed already."
	# What came in another way is not kept yet.
	[ -n "$CHECK" ] || [ -e "$KEPT/${PKG##*/}" ] || store "$PKG" || true
	if active || answers; then
		go_over "$(own_program)" upgrade ${CHECK:+--check}
		[ -z "$CHECK" ] || return 0
		case $STATUS in
		0) ;;
		4) die "it does not stay up; the journal says why: journalctl -u frr" ;;
		*) die "it does not run, but another version. A restart interrupts the sessions with neighbors: systemctl restart frr" ;;
		esac
	elif [ -z "$UPGRADE$CHECK" ]; then
		quiet systemctl enable frr.service || true
		systemctl start frr.service
	fi
}

### The way back

remove_new() {
	case $FORMAT in
	# It may be there in part only.
	deb) quiet apt-get remove -y frr-rust || quiet dpkg --remove --force-remove-reinstreq frr-rust || true ;;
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
				{ [ $FORMAT = deb ] && remove_new && quiet dpkg -i --force-confold "$@"; } || true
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
		quiet systemctl reset-failed "$p" || true
		quiet systemctl restart "$p" || failed=1
	done
	if [ -z "$UNITS" ] && [ -n "$WAS_RUNNING" ]; then
		warn "FRR was not started by systemd. Start it as before."
	fi
	[ -z "$failed" ] || return 1
	mv "$save/state" "$save/state.done"
	say "    FRR is as it was before.$([ -n "$WAS_RUNNING" ] || echo " It did not run then.")"
}

rollback() {
	local s f
	# The newest. Going back a second time needs another replacement first.
	# shellcheck disable=SC2012
	s=$(ls -d "$BACKUPS"/*/state 2>/dev/null | tail -n 1)
	[ -n "$s" ] || die "no FRR has been replaced here"
	s=${s%/state}
	say "FRR from $s comes back, with the configuration of then. What has been configured since"
	say "is kept in $s/etc.after."
	confirm
	# Libraries that only FRR needed may have been cleared up since.
	set --
	for f in "$s/packages/"*; do [ ! -f "$f" ] || set -- "$@" "$f"; done
	# Without frr-rust, or with a part of it, there is nothing to lose: its installation was interrupted.
	if [ $# != 0 ] && [ -z "$FORCE" ] && [ -n "$(installed)" ] && ! packages_swap fetch frr-rust "$@"; then
		die "FRR cannot be installed now, perhaps for want of a library that has to be downloaded (see $LOG). Nothing has been changed; --force tries it nevertheless."
	fi
	no_break
	restore_frr "$s" || die "FRR has not come back completely"
}

# The process that has the lock. Its number can be that of another one by now, which began
# at another time.
holder() {
	local p t
	{ read -r p t <"$LOCK" && [ "$(awk '{ print $22 }' "/proc/$p/stat")" = "$t" ] && echo "$p"; } 2>/dev/null
}

lock() {
	# Looking and taking it are one step. The file stays, for those who wait here.
	exec 9>>"$LOCK"
	flock 9
	if holder >/dev/null; then die "another installation or upgrade is going on, by process $(holder)"; fi
	echo "$$ $(awk '{ print $22 }' "/proc/$$/stat")" >"$LOCK"
	exec 9>&-
}

at_exit() {
	local r=$? c="$CRITICAL"
	trap - EXIT
	trap '' HUP INT QUIT TERM PIPE
	if [ -n "$c" ]; then
		CRITICAL=
		set +e
		journalctl -u frr.service -n 30 --no-pager >>"$LOG" 2>&1
		finish_packages
		if [ "$c" = own ]; then
			back_own
		elif [ $OLD != none ]; then
			restore_frr "$SAVE" || say "error: FRR has not come back completely"
		fi
		r=1
	fi
	rm -rf "$WORK"
	: >"$LOCK"
	exit $r
}

main() {
	local version='' back='' from=''
	FROM='' YES='' FORCE='' CHECK='' USE_RUNNING='' REJECTED='' CRITICAL='' PREV='' UPGRADE='' OPTION=--yes APART=''
	case ${0##*/} in frr-upgrade) UPGRADE=1 OPTION=--restart ;; esac
	if [ -n "$UPGRADE" ] && [ -r /etc/default/frr-upgrade ]; then
		set -a
		# Its last command may be a condition that does not hold.
		# shellcheck disable=SC1091
		. /etc/default/frr-upgrade || true
		set +a
		from=$FROM FROM=
	fi
	while [ $# -gt 0 ]; do
		case ${UPGRADE:+upgrade}$1 in
		--check | upgrade--check) CHECK=1 ;;
		--force | upgrade--force) FORCE=1 ;;
		-y | --yes | upgrade--restart) YES=1 ;;
		--rollback) back=1 ;;
		--use-running) USE_RUNNING=1 ;;
		--version | --from | upgrade--version | upgrade--from)
			[ $# -ge 2 ] || { echo "$1 needs a value" >&2 && exit 2; }
			if [ "$1" = --from ]; then FROM=${2%/}; else version=${2#v}; fi
			shift
			;;
		-h | --help | upgrade-h | upgrade--help)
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
	# No questions, and no other service is restarted because one of its libraries is new.
	export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
	PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin
	[ "$(id -u)" = 0 ] || { echo "error: this needs root, for example with sudo" >&2 && exit 1; }
	[ -n "$FROM" ] || FROM=$from
	case $FROM in
	'')
		FROM=https://github.com/$REPO/releases/latest/download
		[ -z "$version" ] || FROM=https://github.com/$REPO/releases/download/v$version
		;;
	*://*) ;;
	*) FROM=$(cd "$FROM" && pwd) ;;
	esac
	umask 022
	echo "--- $(date)" >>"$LOG" || die "cannot write to $LOG"
	# Statements of the configuration get here, with passwords.
	chmod 600 "$LOG"
	lock
	WORK=
	trap at_exit EXIT
	trap 'exit 1' HUP INT QUIT TERM
	# The scripts of the packages leave the rest to this one: see packaging/setup.sh.
	export FRR_UPGRADE=1
	# Those of a run that was killed.
	rm -rf /var/cache/frr-rust.??????
	# Programs may not be started from /tmp everywhere. Only root can read it.
	WORK=$(mktemp -d /var/cache/frr-rust.XXXXXX)

	detect_system
	[ -n "$CHECK" ] || finish_packages
	if [ -n "$back" ]; then
		rollback
		exit
	fi
	detect_frr
	if [ -n "$UPGRADE" ] && { [ $OLD != none ] || [ -z "$OWN" ]; }; then
		die "this only upgrades frr-rust. Install it with install.sh, see https://github.com/$REPO"
	fi
	if [ $OLD != none ]; then
		collect_config
	else
		# If the replacement of FRR was interrupted before this, or was not done by this script.
		[ -z "$OWN" ] || [ -n "$UPGRADE$CHECK" ] || forget_old
		CONF_DIR=/etc/frr
		: >"$WORK/frr.conf"
		[ ! -e /etc/frr/frr.conf ] || cat /etc/frr/frr.conf >"$WORK/frr.conf"
	fi
	check_kernel "$WORK/frr.conf"
	hidden_defaults "$WORK/frr.conf" >"$WORK/hidden"
	if [ $OLD != none ]; then
		check_habits
	elif [ -n "$CHECK" ] && [ -s "$WORK/frr.conf" ]; then
		show_hidden
	fi
	get_package
	if [ $OLD = none ] && [ -n "$OWN" ] && [ -z "$FORCE$INCOMPLETE" ]; then
		if [ "$OWN" = "$NEW" ]; then
			same
			exit 0
		fi
		if [ -z "$version" ] && at_least "$OWN" "$NEW"; then
			step "frr-rust $WAS is here, which is newer than $WILL. To go back: --version $WILL"
			exit 0
		fi
	fi
	[ $OLD != none ] || [ -z "$OWN" ] || step "Installed now: frr-rust $WAS. To be installed: frr-rust $WILL."
	unpack
	try_config
	if [ -n "$REJECTED" ] && [ -z "$FORCE" ]; then
		die "nothing has been changed. Change these statements, or go on without them: --force"
	fi
	if [ $OLD = none ] && [ -n "$OWN" ]; then
		upgrade_own
		exit 0
	fi
	[ $OLD = none ] || show_hidden
	if [ -n "$CHECK" ]; then
		step "This would install $WILL$([ $OLD = none ] || echo " in the place of FRR"). Nothing has been changed."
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
			die_package "the package cannot be installed here (see $LOG). Nothing has been changed."
	fi
	SAVE=$BACKUPS/$(date +%Y%m%d-%H%M%S)
	: >"$WORK/sessions"
	if [ $OLD != none ]; then
		sessions >"$WORK/sessions"
		backup
	fi
	CRITICAL=1
	no_break
	replace_frr
	CRITICAL=
	keep
	report
}

# All of it has arrived when this line has.
main "$@"
