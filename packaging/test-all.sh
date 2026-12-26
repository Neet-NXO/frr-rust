#!/bin/bash
# Run test.sh in containers of these distributions, one after the other.
#
#   packaging/test-all.sh [--systemd|--tar] IMAGE...
#
# With --systemd the container is started like a machine. CentOS 7 needs a host with
# version 1 of cgroups for that; everything else works with both. Packages are taken from
# dist, those to upgrade to from dist2 (see test.sh). DOCKER_ARGS: more for `docker run`.
set -uo pipefail
cd "$(dirname "$0")/.."
how='' kind=''
case ${1:-} in
--systemd) how=systemd && shift ;;
--tar) kind=tar && shift ;;
esac
new=${DIST:-$PWD/dist} next=${DIST2:-$PWD/dist2}
[ -d "$next" ] || next=$new
common=(--privileged -v "$PWD/packaging:/packaging:ro" -v "$new:/dist:ro" -v "$next:/dist2:ro" -e OFFLINE ${DOCKER_ARGS:-})
# Images of Debian and Ubuntu forbid packages to start services.
prepare='
rm -f /usr/sbin/policy-rc.d
if command -v apt-get; then apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends systemd systemd-sysv
elif command -v zypper; then zypper -n install systemd gawk
elif command -v dnf; then dnf -y -q install systemd; fi >/dev/null 2>&1; [ -e /sbin/init ] || [ -e /usr/lib/systemd/systemd ]'

# Get the image $1. Only this is tried again: that a registry does not answer for a moment says
# nothing about the packages.
pull() {
	local wait
	docker image inspect "$1" >/dev/null 2>&1 && return
	for wait in 5 15 45 ''; do
		docker pull -q "$1" >/dev/null && return
		[ -z "$wait" ] || { echo "cannot get $1, trying again in $wait s" && sleep $wait; }
	done
	return 1
}

failed=()
for image in "$@"; do
	pull "$image" || { failed+=("$image (cannot get the image)") && continue; }
	if [ -z "$how" ]; then
		docker run --rm "${common[@]}" "$image" sh /packaging/test.sh /dist /dist2 $kind || failed+=("$image")
		continue
	fi
	name=frr-test-$$
	docker run --name $name-0 ${DOCKER_ARGS:-} "$image" sh -c "$prepare" && docker commit $name-0 $name-image >/dev/null &&
		docker run -d --name $name -e container=docker --cgroupns=private --tmpfs /run --tmpfs /tmp:exec "${common[@]}" \
			$name-image sh -c 'exec $(ls /usr/lib/systemd/systemd /lib/systemd/systemd 2>/dev/null | head -1)' >/dev/null &&
		for _ in $(seq 60); do
			docker exec $name systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break
			sleep 0.5
		done &&
		docker exec -e OFFLINE $name sh /packaging/test.sh /dist /dist2 || { failed+=("$image"); docker logs $name 2>&1 | tail -20; docker exec $name journalctl -u frr --no-pager 2>/dev/null | tail -20; }
	{ docker rm -f $name-0 $name; docker rmi $name-image; } >/dev/null 2>&1
done
if [ ${#failed[@]} -gt 0 ]; then
	echo "FAILED: ${failed[*]}"
	exit 1
fi
echo "all $# passed"
