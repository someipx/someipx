#!/bin/sh
# Linux lo cannot deliver link-local multicast. Give only the test processes
# a multicast-capable interface; the host's routes and interfaces stay intact.
set -eu
exec unshare --user --map-root-user --net sh -ec '
    ip link set lo up
    ip link add sx-test0 type dummy
    ip link set sx-test0 up multicast on
    ip -6 addr add fd42::1/64 dev sx-test0 nodad
    ip -6 addr add fe80::1/64 dev sx-test0 nodad
    export SOMEIPX_TEST_IPV6_INTERFACE=sx-test0
    exec "$@"
' sh "$@"
