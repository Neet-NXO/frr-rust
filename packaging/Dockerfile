# Packages for all distributions, with nothing but Docker:
#
#   docker build -f packaging/Dockerfile --output dist .
#   docker build -f packaging/Dockerfile --build-arg CPU=aarch64 --output dist .

FROM ghcr.io/goreleaser/nfpm:v2.49.2 AS nfpm

FROM debian:trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    bzip2 ca-certificates cmake curl gcc libc6-dev make pkg-config python3-venv rustup xz-utils
COPY packaging/requirements.txt /tmp/
RUN python3 -m venv /opt/zig && /opt/zig/bin/pip install -r /tmp/requirements.txt
COPY --from=nfpm /usr/bin/nfpm /usr/local/bin/
ENV PATH=/opt/zig/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY . /src/frr-rust
WORKDIR /src/frr-rust
ARG CPU=x86_64
RUN packaging/build.sh $CPU-unknown-linux-gnu $CPU-unknown-linux-musl \
    && packaging/package.sh $CPU-unknown-linux-gnu $CPU-unknown-linux-musl

FROM scratch
COPY --from=build /src/frr-rust/dist /
