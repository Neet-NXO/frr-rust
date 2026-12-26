#!/bin/bash
# Packages of what build.sh has built, in dist/ (or $DIST).
#
#   packaging/package.sh [TARGET...]    default: x86_64-unknown-linux-gnu
#
# Needs nfpm: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${VERSION:-$(packaging/version.sh)}
export RELEASE=${RELEASE:-1}
out=${DIST:-dist}
mkdir -p "$out"

for target in "${@:-x86_64-unknown-linux-gnu}"; do
	export BIN=${CARGO_TARGET_DIR:-target}/$target/release
	cpu=${target%%-*}
	case $cpu in
	x86_64) export NFPM_ARCH=amd64 ;;
	aarch64) export NFPM_ARCH=arm64 ;;
	*) export NFPM_ARCH=$cpu ;;
	esac
	case $target in
	*-musl) kinds=apk libc=musl ;;
	*) kinds="deb rpm archlinux" libc=glibc2.17 ;;
	esac
	dir=$(mktemp -d)
	for k in $kinds; do
		# 10.7.1-2 has to come after 10.7.1 everywhere. Only for Debian this is so as it is; the
		# others allow no hyphen, and _p is what Alpine has for patches.
		case $k in
		deb) PACKAGE_VERSION=$VERSION ;;
		apk) PACKAGE_VERSION=${VERSION/-/_p} ;;
		*) PACKAGE_VERSION=${VERSION/-/_} ;;
		esac
		export PACKAGE_VERSION
		nfpm package -f packaging/nfpm.yaml -p "$k" -t "$dir/"
		# The names have what users see, also for the frr-upgrade of 10.7.1: see install.sh.
		file=$(ls "$dir")
		mv "$dir/$file" "$out/${file/$PACKAGE_VERSION/$VERSION}"
	done
	name=frr-rust-$VERSION-linux-$cpu-$libc
	mkdir "$dir/$name"
	cp "$BIN"/{frr,vtysh,ospfclient,third-party-licenses.txt} LICENSE packaging/{GPL-3.0.txt,install.sh,setup.sh,frr.openrc} tools/frr.service debian/{networkd.conf,copyright} crates/frr/README.md "$dir/$name"
	tar -czf "$out/$name.tar.gz" --owner=0 --group=0 -C "$dir" "$name"
	rm -rf "$dir"
done
# What the install.sh of the repository looks for, see there.
(cd "$out" && rm -f SHA256SUMS && sha256sum frr-rust* >SHA256SUMS)
ls -l "$out"
