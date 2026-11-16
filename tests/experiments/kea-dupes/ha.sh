#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The same storm against a hot-standby pair with the HA hook (bug_reports/report-17). Needs no root. Needs kea-dhcp4 (with libdhcp_ha.so), dhcp-helper, python3.
#   tests/experiments/kea-dupes/ha.sh COUNT RATE
# Two Keas (dmz-primary, dmz-secondary) on one L2, a relay that names both, COUNT clients at RATE per second. Result on the dev box (2026-11-16, Kea 3.2.1):
# 3000 clients at 300/s: all leased, 0 duplicates; 9000 at 900/s: 7674 completed (the rest lost to overload), 0 duplicates.
here=$(cd "$(dirname "$0")" && pwd)
if [ -z "$INNER" ]; then
  work=$(mktemp -d); cp "$here"/* "$work"/; cd "$work"
  INNER=1 COUNT=${1:-3000} RATE=${2:-300} exec unshare -Urmn bash "$here/ha.sh"
fi
mount -t tmpfs none /run
ip netns add a; ip netns add b; ip netns add r; ip netns add c
ip link add va type veth peer name vra; ip link set va netns a; ip link set vra netns r
ip link add vb type veth peer name vrb; ip link set vb netns b; ip link set vrb netns r
ip link add vrc type veth peer name vc; ip link set vrc netns r; ip link set vc netns c
ip -n r link add br0 type bridge; ip -n r link set vra master br0; ip -n r link set vrb master br0
ip -n r addr add 10.10.0.3/24 dev br0; ip -n r addr add 10.200.0.1/16 dev vrc
for l in vra vrb br0 vrc lo; do ip -n r link set $l up; done
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up; ip -n a route add 10.200.0.0/16 via 10.10.0.3
ip -n b addr add 10.10.0.2/24 dev vb; ip -n b link set vb up; ip -n b link set lo up; ip -n b route add 10.200.0.0/16 via 10.10.0.3
ip netns exec c sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.vc.rp_filter=0
ip -n c link set vc up; ip -n c link set lo up
sed -i 's/"va"/"vb"/' kea-ha-b.json
mkdir -p a b
(cd a; KEA_LOCKFILE_DIR=$PWD KEA_PIDFILE_DIR=$PWD ip netns exec a kea-dhcp4 -c ../kea-ha-a.json >kea.log 2>&1 & echo $! > ../pid.a)
(cd b; KEA_LOCKFILE_DIR=$PWD KEA_PIDFILE_DIR=$PWD ip netns exec b kea-dhcp4 -c ../kea-ha-b.json >kea.log 2>&1 & echo $! > ../pid.b)
sleep 6
ip netns exec r dhcp-helper -n -s 10.10.0.1 -s 10.10.0.2 -i vrc -u root >helper.log 2>&1 &
sleep 1
ip netns exec c python3 storm.py vc $COUNT $RATE > storm.out 2>&1
kill $(cat pid.a pid.b) %1 2>/dev/null; sleep 1
cat storm.out
