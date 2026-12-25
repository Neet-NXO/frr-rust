#!/bin/bash
# Packages of what build.sh has built, in dist/ (or $DIST).
#
#   packaging/package.sh [TARGET...]    default: x86_64-unknown-linux-gnu
#
# Needs nfpm: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
export VERSION RELEASE=${RELEASE:-1}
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
	for k in $kinds; do
		nfpm package -f packaging/nfpm.yaml -p "$k" -t "$out/"
	done
	name=frr-rust-$VERSION-linux-$cpu-$libc
	dir=$(mktemp -d)
	mkdir "$dir/$name"
	cp "$BIN"/{frr,vtysh,ospfclient} packaging/{install.sh,setup.sh,frr.openrc} tools/frr.service debian/{networkd.conf,copyright} crates/frr/README.md "$dir/$name"
	tar -czf "$out/$name.tar.gz" --owner=0 --group=0 -C "$dir" "$name"
	rm -rf "$dir"
done
# What the install.sh of the repository looks for, see there.
(cd "$out" && rm -f SHA256SUMS && sha256sum frr-rust* >SHA256SUMS)
ls -l "$out"
