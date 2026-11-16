#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The K2 experiment (docs/decision/Q-DHCP-3.md, "Local result 2026-11-16"). Needs no root: everything runs in an unprivileged user and network
# namespace. Needs kea-dhcp4, dhcp-helper, tcpdump, iptables, python3.
#   tests/experiments/k2/run.sh SOCKET SERVER [K2]
#     SOCKET  raw | udp         Kea's dhcp-socket-type (the rendered Kea file uses raw)
#     SERVER  node | vip        where the relay points: the node's own address (10.10.0.1) or the VIP (10.10.0.254, added AFTER Kea started)
#     K2      with: a DNAT of udp dport 67 to the VIP onto the node's address
# Prints the client's result and the packets the relay saw. One run is about 15 seconds.
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ -z "$INNER" ]; then
  work=$(mktemp -d); cp "$here"/* "$work"/
  cd "$work"; INNER=1 SOCKET=$1 SERVER=$2 K2=$3 exec unshare -Urmn bash "$here/run.sh"
fi
case "$SERVER" in node) SRV=10.10.0.1;; vip) SRV=10.10.0.254;; esac
mount -t tmpfs none /run
ip netns add a; ip netns add r; ip netns add c
ip link add va type veth peer name vr; ip link set va netns a; ip link set vr netns r
ip link add vrc type veth peer name vc; ip link set vrc netns r; ip link set vc netns c
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n a route add 10.200.1.0/24 via 10.10.0.2
ip -n r addr add 10.10.0.2/24 dev vr; ip -n r addr add 10.200.1.1/24 dev vrc; ip -n r link set vr up; ip -n r link set vrc up; ip -n r link set lo up
ip netns exec c sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.vc.rp_filter=0
ip -n c link set vc up; ip -n c link set lo up
[ -n "$K2" ] && ip netns exec a iptables -t nat -A PREROUTING -d 10.10.0.254 -p udp --dport 67 -j DNAT --to-destination 10.10.0.1
export KEA_LOCKFILE_DIR=$PWD KEA_PIDFILE_DIR=$PWD
ip netns exec a kea-dhcp4 -c kea-$SOCKET.json >kea.log 2>&1 &
sleep 2
ip -n a addr add 10.10.0.254/24 dev va   # the VIP arrives after Kea started, as keepalived does
ip netns exec r dhcp-helper -n -s "$SRV" -i vrc -u root >helper.log 2>&1 &
ip netns exec r timeout 12 tcpdump -n -i vr -l udp port 67 >relay.txt 2>&1 &
sleep 1
echo "socket=$SOCKET relay->$SERVER($SRV) k2=${K2:-off}"
echo "client: $(ip netns exec c python3 discover.py vc 8 2>&1 || true)"
sleep 1
echo "relay saw:"; grep -E '10\.10\.0' relay.txt | head -4 | cut -c1-120
kill %1 %2 %3 2>/dev/null || true
