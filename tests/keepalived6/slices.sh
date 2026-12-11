#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# split-ha's shape under keepalived over IPv6 link-local (Q-HA-50 C, step 2): two nodes, each the owner of one slice, each slice a LAN VIP and a WAN VIP.
# Every live interface (lan0, wan0) runs its own VRRPv3 instance per slice over link-local unicast; a slice's two instances are one vrrp_sync_group, so
# the slice moves whole. Neither node has an IPv4 address of its own on either interface. Checks: each node holds its own slice; a stopped node's slice
# moves to the other; carrier loss on one node's WAN moves that node's whole slice (its LAN VIP too) and leaves the other slice alone; the owner takes
# its slice back. Run as `unshare -Urnm tests/keepalived6/slices.sh` (tests/test_keepalived6_bed.py). Exits 77 (skip) when it cannot run.
set -u
KA=${KEEPALIVED:-/usr/bin/keepalived}
[ -x "$KA" ] || { echo "SKIP keepalived missing"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
W=$(mktemp -d); trap 'pkill -9 -x keepalived 2>/dev/null; rm -rf "$W"' EXIT
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
waitfor() { local n=$1; shift; for i in $(seq $((n*10))); do "$@" && return 0; sleep 0.1; done; "$@"; }

LAN_A=10.30.0.1; LAN_B=10.30.0.2; WAN_A=203.0.113.11; WAN_B=203.0.113.12
ip netns add fa && ip netns add fb && ip netns add seg || { echo "SKIP no network namespaces"; exit 77; }
ip -n seg link set lo up
for s in lan wan; do ip -n seg link add br$s type bridge; ip -n seg link set br$s up; done
for x in a b; do
  ip -n f$x link set lo up
  for s in lan wan; do
    ip link add ${s}0 netns f$x type veth peer name $s$x netns seg
    ip -n seg link set $s$x master br$s; ip -n seg link set $s$x up
    ip netns exec f$x sysctl -qw net.ipv6.conf.${s}0.addr_gen_mode=1
    ip -n f$x addr add fe80::$x/64 dev ${s}0       # the same link-local on both segments: a different link each
    ip -n f$x link set ${s}0 up
  done
done
sleep 2   # DAD

inst() { # name iface vrid priority me peer vip_ll vip4
  cat <<C
vrrp_instance $1 {
    state BACKUP
    interface $2
    virtual_router_id $3
    priority $4
    advert_int 1
    native_ipv6
    unicast_src_ip fe80::$5
    unicast_peer {
        fe80::$6
    }
    virtual_ipaddress {
        $7/64
    }
    virtual_ipaddress_excluded {
        $8 dev $2
    }
}
C
}
conf() { # me peer: the owner of slice <me> has 150 on it, 100 on the other's
  local pa=100 pb=100
  [ $1 = a ] && pa=150 || pb=150
  mkdir -p "$W/$1"
  {
    echo "global_defs { router_id fw-$1 }"
    echo "vrrp_sync_group slice_a { group { lan_a wan_a } }"
    echo "vrrp_sync_group slice_b { group { lan_b wan_b } }"
    inst lan_a lan0 41 $pa $1 $2 fe80::41:1 $LAN_A/24
    inst wan_a wan0 51 $pa $1 $2 fe80::51:1 $WAN_A/24
    inst lan_b lan0 42 $pb $1 $2 fe80::42:1 $LAN_B/24
    inst wan_b wan0 52 $pb $1 $2 fe80::52:1 $WAN_B/24
  } > "$W/$1/keepalived.conf"
}
conf a b; conf b a
for x in a b; do ip netns exec f$x $KA -t -f $W/$x/keepalived.conf -l > "$W/$x/configtest" 2>&1; echo $? > "$W/$x/rc"; done
check "keepalived accepts both configurations (four instances, two sync groups)" bash -c "[ \$(cat $W/a/rc) = 0 ] && [ \$(cat $W/b/rc) = 0 ]" || cat "$W/a/configtest"

start() { ip netns exec f$1 unshare -m bash -c "mount -t tmpfs t /run; exec $KA -n -l -D -P -f $W/$1/keepalived.conf -p $W/$1/ka.pid -r $W/$1/vrrp.pid" >>"$W/$1/log" 2>&1 & }
has() { ip -n f$1 -4 addr show dev $2 | grep -q "inet $3/"; }
slice() { # node slice: holds both of the slice's VIPs
  if [ $2 = a ]; then has $1 lan0 $LAN_A && has $1 wan0 $WAN_A; else has $1 lan0 $LAN_B && has $1 wan0 $WAN_B; fi
}
none() { # node slice: holds neither
  if [ $2 = a ]; then ! has $1 lan0 $LAN_A && ! has $1 wan0 $WAN_A; else ! has $1 lan0 $LAN_B && ! has $1 wan0 $WAN_B; fi
}
F="$(declare -f has slice none); LAN_A=$LAN_A LAN_B=$LAN_B WAN_A=$WAN_A WAN_B=$WAN_B"
start a; start b
check "each node holds its own slice: fa slice a (LAN and WAN), fb slice b" waitfor 20 bash -c "$F; slice a a && slice b b && none a b && none b a"

kill -TERM "$(cat $W/a/ka.pid)"
check "fa stopped: fb holds both slices" waitfor 10 bash -c "$F; slice b a && slice b b && none a a"
waitfor 5 bash -c "! kill -0 $(cat $W/a/ka.pid) 2>/dev/null"
start a
check "fa back: it takes slice a back, fb keeps slice b" waitfor 20 bash -c "$F; slice a a && slice b b && none a b && none b a"

ip -n seg link set wana down      # carrier loss on fa's WAN only
check "fa's WAN loses carrier: slice a moves whole to fb (its LAN VIP too: the sync group), slice b stays" waitfor 15 bash -c "$F; slice b a && slice b b && none a a"
ip -n seg link set wana up
check "fa's WAN is back: fa takes slice a back" waitfor 20 bash -c "$F; slice a a && slice b b && none a b && none b a"

grep -h "Entering\|Sync group" "$W/a/log" | sed 's/^.*2026: //' | sort | uniq -c | sort -rn | head -8 | sed 's/^/INFO fa /'
[ "$fail" != 0 ] && { echo "--- fa log"; tail -40 "$W/a/log"; }
exit $fail
