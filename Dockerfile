# FRR in Debian 13, built with the newest stable Rust and otherwise Debian's own packages.
#
#   docker build -t frr-rust .
#   docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
#       -v ./r1:/etc/frr frr-rust          # r1/frr.conf; changes are saved to it
#   docker exec -it r1 vtysh
#
# Only the package, for a Debian 13 machine:
#   docker build --target deb --output . .
#
# Rust, the crates and all that has been compiled are kept for the next time.

FROM debian:trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates cmake debhelper libpcre2-dev python3 rustup
COPY . /src/frr-rust
WORKDIR /src/frr-rust
# QUICK=1 is for trying the package out: built faster, but the programs are much slower.
ARG QUICK=
# The package has no debugging information either way; without it, building is faster.
RUN --mount=type=cache,id=frr-rust,target=/cache,sharing=locked \
    cache=/cache/$(dpkg --print-architecture); \
    export RUSTUP_HOME=$cache/rustup CARGO_HOME=$cache/cargo CARGO_TARGET_DIR=$cache/target${QUICK:+-quick} \
        CARGO_PROFILE_RELEASE_DEBUG=0 DEB_BUILD_OPTIONS=noautodbgsym; \
    if [ -n "$QUICK" ]; then \
        export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 \
            CARGO_PROFILE_RELEASE_OPT_LEVEL=0; \
    fi; \
    rustup update --no-self-update && tools/cached.sh dpkg-buildpackage -b -us -uc

FROM scratch AS deb
COPY --from=build /src/frr-rust_*.deb /

FROM debian:trixie-slim
COPY --from=deb / /tmp/deb/
# systemd-standalone-sysusers is enough for the package: no systemd in here.
RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping systemd-standalone-sysusers /tmp/deb/*.deb \
    && rm -rf /tmp/deb /var/lib/apt/lists/*
# As in tools/frr.service.
ENV MIMALLOC_PURGE_DELAY=0 MIMALLOC_ALLOW_THP=0
CMD ["frr", "-f", "/etc/frr/frr.conf"]
