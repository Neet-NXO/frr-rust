#!/bin/bash
# Programs that run on any distribution, whatever this one is.
#
#   packaging/build.sh [TARGET...]      default: x86_64-unknown-linux-gnu
#
# TARGET-unknown-linux-gnu needs glibc 2.17 (CentOS 7) or later at run time, and
# TARGET-unknown-linux-musl nothing at all (Alpine). Other architectures are cross-compiled.
#
# QUICK=1 is for trying the packages out: built faster, but the programs are much slower.
#
# Needs: rustup, cmake, pkg-config, curl, and `pip install -r packaging/requirements.txt`. Zig is
# the C compiler and linker that knows all versions of glibc.
set -euo pipefail
cd "$(dirname "$0")/.."

GLIBC=2.17
# libyang needs it. Within the program, so that no distribution has to have it.
PCRE2=10.47
PCRE2_SHA256=47fe8c99461250d42f89e6e8fdaeba9da057855d06eb7fc08d9ca03fd08d7bc7

# The compiler asks for rustc, in directories where rust-toolchain.toml says nothing.
RUSTUP_TOOLCHAIN=$(rustup show active-toolchain | cut -d ' ' -f 1)
export RUSTUP_TOOLCHAIN
ziglang=$(python3 -c 'import os, ziglang; print(os.path.dirname(ziglang.__file__))')
out=$(realpath -m "${CARGO_TARGET_DIR:-target}")
mkdir -p "$out/pcre2"
src=$out/pcre2/pcre2-$PCRE2
# Not only the directory: the cache of the CI keeps empty ones.
if [ ! -f "$src/CMakeLists.txt" ]; then
	tar=$src.tar.bz2
	curl -fsSL --retry 3 -o "$tar" "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-$PCRE2/pcre2-$PCRE2.tar.bz2"
	echo "$PCRE2_SHA256  $tar" | sha256sum -c - >&2
	tar -xjf "$tar" -C "$out/pcre2"
fi

for target in "${@:-x86_64-unknown-linux-gnu}"; do
	rustup target add "$target"
	case $target in
	*-gnu) zig=$target.$GLIBC ;;
	*) zig=$target ;;
	esac
	lib=$out/pcre2/$zig
	if [ ! -f "$lib/lib/libpcre2-8.a" ]; then
		cat >"$out/pcre2/cc-$zig" <<-EOF
			#!/bin/sh
			exec cargo-zigbuild zig cc -- -target ${zig/-unknown/} "\$@"
		EOF
		cat >"$out/pcre2/ar-$zig" <<-'EOF'
			#!/bin/sh
			exec cargo-zigbuild zig ar -- "$@"
		EOF
		chmod +x "$out/pcre2/cc-$zig" "$out/pcre2/ar-$zig"
		# What a failed attempt has left would be taken as it is.
		rm -rf "$lib"
		cmake -S "$src" -B "$lib/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$lib" -DCMAKE_INSTALL_LIBDIR=lib \
			-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="${target%%-*}" -DCMAKE_C_COMPILER="$out/pcre2/cc-$zig" \
			-DCMAKE_AR="$out/pcre2/ar-$zig" -DCMAKE_RANLIB=/bin/true \
			-DBUILD_SHARED_LIBS=OFF -DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_BUILD_TESTS=OFF >&2
		cmake --build "$lib/build" --target install >&2
		rm -rf "$lib/build"
	fi
	# One of the system must not be found first, neither by CMake nor by cargo.
	export PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_ALL_STATIC=1 PKG_CONFIG_LIBDIR=$lib/lib/pkgconfig PKG_CONFIG_PATH='' CMAKE_PREFIX_PATH=$lib
	# 25 MB instead of 260. For a debugger: without these two.
	export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_STRIP=symbols
	if [ -n "${QUICK:-}" ]; then
		export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_PROFILE_RELEASE_OPT_LEVEL=0
	fi
	cargo zigbuild --release --locked --target "$zig" -p frr -p ospf
	others=("PCRE2 $PCRE2=$src/LICENCE.md" "Zig, its compiler-rt=$ziglang/LICENSE" "libunwind of LLVM=$ziglang/lib/libunwind/LICENSE.TXT")
	case $target in *-musl) others+=("musl=$ziglang/lib/libc/musl/COPYRIGHT") ;; esac
	packaging/notices.py "$target" "${others[@]}" >"$out/$target/release/third-party-licenses.txt"
	ls -l "$out/$target/release/"{frr,vtysh,ospfclient,third-party-licenses.txt} >&2
done
