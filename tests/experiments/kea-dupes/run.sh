#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The Kea duplicate-address experiment (bug_reports/report-17). Needs no root: unprivileged user and network namespaces. Needs kea-dhcp4, dhcp-helper, python3.
#   tests/experiments/kea-dupes/run.sh THREADS COUNT RATE
# COUNT clients (DISCOVER, OFFER, REQUEST, ACK) go through a dhcp-helper relay to a plain multi-threaded Kea with a memfile at RATE clients per second;
# the last lines say how many addresses two clients both got ACKed for (duplicates). Result on the dev box (2026-11-16, Kea 3.2.1): 0 duplicates in
# 1500 clients at 150/s with 4 and 1 threads, 6000 at 1500/s with 4 threads and 6000 at 3000/s with 8 threads. The rig's duplicates need something more.
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ -z "$INNER" ]; then
  work=$(mktemp -d); cp "$here"/* "$work"/; cd "$work"
  INNER=1 THREADS=${1:-4} COUNT=${2:-1500} RATE=${3:-150} exec unshare -Urmn bash "$here/run.sh"
fi
mount -t tmpfs none /run
ip netns add a; ip netns add r; ip netns add c
ip link add va type veth peer name vr; ip link set va netns a; ip link set vr netns r
ip link add vrc type veth peer name vc; ip link set vrc netns r; ip link set vc netns c
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n a route add 10.200.0.0/16 via 10.10.0.2
ip -n r addr add 10.10.0.2/24 dev vr; ip -n r addr add 10.200.0.1/16 dev vrc; ip -n r link set vr up; ip -n r link set vrc up; ip -n r link set lo up
ip netns exec c sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.vc.rp_filter=0
ip -n c link set vc up; ip -n c link set lo up
sed "s/THREADS/$THREADS/" kea.json > kea.run.json
export KEA_LOCKFILE_DIR=$PWD KEA_PIDFILE_DIR=$PWD
ip netns exec a kea-dhcp4 -c kea.run.json >kea.log 2>&1 &
sleep 2
ip netns exec r dhcp-helper -n -s 10.10.0.1 -i vrc -u root >helper.log 2>&1 &
sleep 1
ip netns exec c python3 storm.py vc "$COUNT" "$RATE"
kill %1 %2 2>/dev/null || true
