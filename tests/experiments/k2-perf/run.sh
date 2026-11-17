#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Q-DHCP-4: Kea raw vs udp sockets, throughput and latency with perfdhcp. Needs no root (unprivileged namespaces). Needs kea-dhcp4, perfdhcp, dhcp-helper.
#   tests/experiments/k2-perf/run.sh SOCKET MODE RATE COUNT
#     SOCKET raw|udp   MODE direct (client on Kea's link) | relay (client behind dhcp-helper)
# perfdhcp does the full DORA; the output has the rate, drops and the round-trip times.
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ -z "$INNER" ]; then
  exec env INNER=1 SOCKET=$1 MODE=$2 RATE=${3:-500} COUNT=${4:-20000} unshare -Urmn bash "$here/run.sh"
fi
work=$(mktemp -d); cd "$work"; mount -t tmpfs none /run
ip netns add a; ip netns add r; ip netns add c
ip link add va type veth peer name vr; ip link set va netns a
if [ "$MODE" = relay ]; then
  ip link set vr netns r; ip link add vrc type veth peer name vc; ip link set vrc netns r; ip link set vc netns c
else  # the client is on Kea's own link
  ip link set vr netns c; ip -n c link set vr name vc
fi
ip -n a addr add 10.10.0.1/16 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n c link set vc up; ip -n c link set lo up
[ "$MODE" = relay ] && ip -n c addr add 10.200.0.2/16 dev vc || true
ip netns exec c sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.vc.rp_filter=0
if [ "$MODE" = relay ]; then
  ip -n a addr flush dev va; ip -n a addr add 10.10.0.1/24 dev va
  ip -n a route add 10.200.0.0/16 via 10.10.0.2
  ip -n r addr add 10.10.0.2/24 dev vr; ip -n r addr add 10.200.0.1/16 dev vrc; ip -n r link set vr up; ip -n r link set vrc up; ip -n r link set lo up
  SUBNET=10.200.0.0/16; POOL="10.200.1.0 - 10.200.200.255"
  ip netns exec r dhcp-helper -n -s 10.10.0.1 -i vrc -u root >helper.log 2>&1 &
else
  SUBNET=10.10.0.0/16; POOL="10.10.1.0 - 10.10.200.255"
fi
cat > kea.json <<J
{"Dhcp4": {"interfaces-config": {"interfaces": ["va"], "dhcp-socket-type": "$SOCKET"}, "valid-lifetime": 600,
 "multi-threading": {"enable-multi-threading": true, "thread-pool-size": 4, "packet-queue-size": 1024},
 "lease-database": {"type": "memfile", "persist": false},
 "subnet4": [{"id": 1, "subnet": "$SUBNET", "pools": [{"pool": "$POOL"}]}],
 "loggers": [{"name": "kea-dhcp4", "output_options": [{"output": "stderr"}], "severity": "WARN"}]}}
J
export KEA_LOCKFILE_DIR=$PWD KEA_PIDFILE_DIR=$PWD
ip netns exec a kea-dhcp4 -c kea.json >kea.log 2>&1 &
KP=$!
sleep 2
echo "socket=$SOCKET mode=$MODE rate=$RATE count=$COUNT"
# a real client (storm.py: no address, source port 68, broadcast flag) for the direct link; perfdhcp insists on an address and port 67 there
if [ "$MODE" = direct ]; then
  ip netns exec c python3 "$here/../kea-dupes/storm.py" vc "$COUNT" "$RATE" 2>&1 | tail -4
else
  ip netns exec c perfdhcp -4 -l vc -r "$RATE" -n "$COUNT" -R 60000 -t 1 2>&1 | tee perf.out | grep -E "Rate:|^drops:|avg delay: [0-9]|max delay"
fi
echo "kea cpu: $(ps -o cputime= -p $KP)"
kill $KP; kill %1 2>/dev/null || true
