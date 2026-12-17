#!/usr/bin/env bash
# Tests the a-Shell menu in Docker. Everything happens on a private Docker
# network (--internal: no route out) with four stand-in devices; the
# scanner container also drops any packet leaving that network.
#
#   a-Shell/test.sh                     # Python 3.13, as in a-Shell
#   PYTHON_VERSION=3.9 a-Shell/test.sh  # the oldest Python it supports
set -euo pipefail
cd "$(dirname "$0")"
# Git Bash on Windows would rewrite the /src paths below.
export MSYS_NO_PATHCONV=1

IMAGE=portscan-ashell-test
NETWORK=portscan-ashell-test
SUBNET=172.30.250
PYTHON="${PYTHON_VERSION:-3.13}"
CONTAINERS="ps-router ps-printer ps-quiet ps-dark ps-scanner"

cleanup() {
    # shellcheck disable=SC2086
    docker rm -f $CONTAINERS > /dev/null 2>&1 || true
    docker network rm "$NETWORK" > /dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "Building the test image (Python $PYTHON)..."
docker build -q --build-arg PYTHON="$PYTHON" -t "$IMAGE" -f tests/Dockerfile . > /dev/null
# Docker's gateway (the Docker host) goes at .254, where the scanner drops
# every packet to it; a stand-in router takes .1.
docker network create --internal --subnet "$SUBNET.0/24" --gateway "$SUBNET.254" "$NETWORK" > /dev/null

device() {
    docker run -d --name "ps-$1" --hostname "$1" --network "$NETWORK" --ip "$SUBNET.$2" \
        --cap-add NET_ADMIN "$IMAGE" sh /src/tests/device.sh "$1" > /dev/null
}
device router 1
device printer 10
device quiet 11
device dark 12
sleep 3
for name in router printer quiet dark; do
    if [ "$(docker inspect -f '{{.State.Running}}' "ps-$name")" != "true" ]; then
        echo "The $name device did not start:"
        docker logs "ps-$name"
        exit 1
    fi
done

status=0
echo "== Scanner (ping allowed)"
docker run --rm --name ps-scanner --network "$NETWORK" --ip "$SUBNET.5" --cap-add NET_ADMIN \
    --sysctl net.ipv4.ping_group_range="0 2147483647" \
    "$IMAGE" sh /src/tests/menu_tests.sh main || status=1

echo "== Scanner (no ping)"
docker run --rm --name ps-scanner --network "$NETWORK" --ip "$SUBNET.5" --cap-add NET_ADMIN \
    --sysctl net.ipv4.ping_group_range="1 0" \
    "$IMAGE" sh /src/tests/menu_tests.sh noping || status=1

exit $status
