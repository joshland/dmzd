#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# keepalived over IPv6 link-local moving IPv4 VIPs (Q-HA-50 C, step 2: the runtime proof of the bridge before split-ha renders it).
# Two firewalls (network namespaces fa, fb) and a LAN client (ns lc) on one segment (a bridge in lc). The firewalls' LAN interfaces carry NO IPv4 address,
# only a fixed IPv6 link-local one; keepalived runs one VRRPv3 instance per firewall on that live interface (native_ipv6, unicast to the peer's fe80::),
# with an IPv6 link-local VIP and the IPv4 VIP 10.30.0.1/24 in virtual_ipaddress_excluded. Checks: one MASTER holds the IPv4 VIP; the client learns
# the MASTER's MAC from gratuitous ARP without asking; a clean stop, a carrier loss on the live interface and a SIGKILL each move the VIP; the time of
# each takeover. Run as `unshare -Urnm tests/keepalived6/bed.sh` (tests/test_keepalived6_bed.py does). Exits 77 (skip) when it cannot run.
set -u
KA=${KEEPALIVED:-/usr/bin/keepalived}
[ -x "$KA" ] && command -v tcpdump >/dev/null || { echo "SKIP keepalived or tcpdump missing"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
W=$(mktemp -d); trap 'for p in "$W"/*/ka.pid; do kill -9 $(cat "$p" 2>/dev/null) 2>/dev/null; done; pkill -9 -x keepalived 2>/dev/null; pkill -9 -x tcpdump 2>/dev/null; rm -rf "$W"' EXIT
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
note() { echo "INFO $*"; }

VIP4=10.30.0.1; CLI4=10.30.0.50
ip netns add fa && ip netns add fb && ip netns add lc || { echo "SKIP no network namespaces"; exit 77; }
ip -n lc link add br0 type bridge; ip -n lc link set br0 up; ip -n lc link set lo up
for x in a b; do
  ip link add lan0 netns f$x type veth peer name p$x netns lc
  ip -n lc link set p$x master br0; ip -n lc link set p$x up
  ip -n f$x link set lo up
  ip netns exec f$x sysctl -qw net.ipv6.conf.lan0.addr_gen_mode=1   # no kernel link-local: the fixed one below is the node's only address
  ip -n f$x addr add fe80::$x/64 dev lan0
  ip -n f$x link set lan0 up
done
ip -n lc addr add $CLI4/24 dev br0
MAC_A=$(ip -n fa -br link show lan0 | awk '{print $3}'); MAC_B=$(ip -n fb -br link show lan0 | awk '{print $3}')
check "the firewalls' LAN interfaces have no IPv4 address (only fe80::a and fe80::b)" bash -c "! ip -n fa -4 addr show dev lan0 | grep -q inet && ! ip -n fb -4 addr show dev lan0 | grep -q inet"
for i in $(seq 40); do ip -n fa -6 addr show dev lan0 | grep -q tentative || break; sleep 0.25; done   # DAD

conf() { # me peer priority
  mkdir -p "$W/$1"
  cat > "$W/$1/keepalived.conf" <<C
global_defs {
    router_id fw-$1
}
vrrp_instance lan {
    state BACKUP
    interface lan0
    virtual_router_id 30
    priority $3
    advert_int 1
    native_ipv6
    unicast_src_ip fe80::$1
    unicast_peer {
        fe80::$2
    }
    virtual_ipaddress {
        fe80::30:1/64
    }
    virtual_ipaddress_excluded {
        $VIP4/24 dev lan0
    }
}
C
}
conf a b 150
conf b a 100
for x in a b; do ip netns exec f$x $KA -t -f $W/$x/keepalived.conf -l > "$W/$x/configtest" 2>&1; echo $? > "$W/$x/configtest.rc"; done
check "keepalived accepts both configurations (keepalived -t)" bash -c "[ \$(cat $W/a/configtest.rc) = 0 ] && [ \$(cat $W/b/configtest.rc) = 0 ]" || cat "$W/a/configtest"

start() { # x
  ip netns exec f$1 unshare -m bash -c "mount -t tmpfs t /run; exec $KA -n -l -D -P -f $W/$1/keepalived.conf -p $W/$1/ka.pid -r $W/$1/vrrp.pid" >>"$W/$1/log" 2>&1 &
  echo $! > "$W/$1/ka.pid"
}
holds() { ip -n f$1 -4 addr show dev lan0 | grep -q "inet $VIP4/"; }
mac_seen() { ip -n lc neigh show $VIP4 dev br0 | grep -qi "$1"; }
# the state changes, from keepalived's own log (a notify script would not run here: in a user namespace / belongs to an unmapped user, and keepalived
# runs no script whose path another user could write)
states() { grep -o "Entering [A-Z]* STATE" "$W/$1/log" | awk '{print $2}' | tr '\n' ' '; }
waitfor() { local n=$1; shift; for i in $(seq $((n*10))); do "$@" && return 0; sleep 0.1; done; "$@"; }

# the client listens for ARP from the VIP while nothing asks: a gratuitous ARP is the only way its neighbour entry learns a new MAC
ip netns exec lc tcpdump -l -n -e -i br0 arp > "$W/arp.log" 2>/dev/null &
sleep 0.5
start b; sleep 1; start a
check "fa becomes MASTER and holds the IPv4 VIP; fb holds none" waitfor 15 bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"
note "states so far: fa $(states a); fb $(states b)"
check "the client reaches the VIP (fa answers)" ip netns exec lc ping -c2 -W1 $VIP4
check "the client's neighbour entry for the VIP is fa's MAC" mac_seen "$MAC_A"
garps() { grep -c "^.* $1 > ff:ff:ff:ff:ff:ff.*who-has $VIP4 .*tell $VIP4," "$W/arp.log"; }
check "fa sent gratuitous ARP for the IPv4 VIP (an ARP from $VIP4 about itself, nobody asked)" bash -c "[ \$(grep -c '$MAC_A > ff:ff:ff:ff:ff:ff.*who-has $VIP4 .*tell $VIP4,' $W/arp.log) -ge 1 ]"

takeover() { # label, action on a
  local label=$1; shift
  local t0=$(date +%s.%N)
  "$@"
  if waitfor 20 bash -c "$(declare -f holds); VIP4=$VIP4; holds b"; then
    local t1=$(date +%s.%N)
    echo "PASS $label: fb holds the IPv4 VIP after $(python3 -c "print(round($t1 - $t0, 2))") s"
  else
    echo "FAIL $label: fb never took the IPv4 VIP"; fail=1
  fi
  check "$label: the client's neighbour entry moved to fb's MAC without asking (gratuitous ARP)" waitfor 5 mac_seen "$MAC_B"
  check "$label: the client reaches the VIP through fb" ip netns exec lc ping -c2 -W1 $VIP4
}
back() { # restart a, wait for preemption
  start a
  check "after fa is back it preempts: fa holds the IPv4 VIP, fb none" waitfor 20 bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"
  waitfor 5 mac_seen "$MAC_A"
}

# 1. a clean stop (SIGTERM): keepalived sends priority 0 and removes its addresses
takeover "clean stop of fa's keepalived" kill -TERM "$(cat $W/a/ka.pid)"
check "clean stop: fa removed the IPv4 VIP" bash -c "$(declare -f holds); VIP4=$VIP4; ! holds a"
waitfor 5 bash -c "! kill -0 $(cat $W/a/ka.pid) 2>/dev/null"
back

# 2. carrier loss of the live interface on fa (the segment the VIP lives on fails, R-ELECT-17)
takeover "carrier loss on fa's LAN interface" ip -n lc link set pa down
ip -n lc link set pa up
check "carrier back: fa preempts again" waitfor 20 bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"
waitfor 5 mac_seen "$MAC_A"

# 3. SIGKILL of both keepalived processes (the parent and its VRRP child; killing the parent alone makes the child shut down cleanly): nothing removes
# the addresses or sends priority 0; fb takes over after the master-down interval and fa keeps a stale VIP (R-ELECT-13's case)
takeover "SIGKILL of fa's keepalived (parent and VRRP child)" kill -KILL "$(cat $W/a/ka.pid)" "$(cat $W/a/vrrp.pid)"
if bash -c "$(declare -f holds); VIP4=$VIP4; holds a"; then
  note "SIGKILL: fa still carries $VIP4 (keepalived could not remove it): two nodes hold the IPv4 VIP until fa's keepalived starts again"
else
  note "SIGKILL: fa does not carry $VIP4 any more"
fi
back
check "after the restart fa holds the VIP once (no duplicate address left)" bash -c "[ \$(ip -n fa -4 addr show dev lan0 | grep -c 'inet $VIP4/') -eq 1 ]"

# Q-HA-51: VRRPv3 has no authentication. A LAN host that forges each node's peer (its link-local, priority 255) makes both nodes BACKUP: nobody
# holds the IPv4 VIP while the forged adverts last. Recorded as INFO (the risk the record is about), not as a check of dmzd.
FORGE="$(dirname "$(readlink -f "$0")")/forge.py"
MA=$(ip -n fa -br link show lan0 | awk '{print $3}'); MB=$(ip -n fb -br link show lan0 | awk '{print $3}')
ip netns exec lc python3 -I "$FORGE" br0 fe80::b fe80::a $MA 30 fe80::30:1 8 2>>"$W/forge.err" & f1=$!
ip netns exec lc python3 -I "$FORGE" br0 fe80::a fe80::b $MB 30 fe80::30:1 8 2>>"$W/forge.err" & f2=$!
sleep 5
if ! bash -c "$(declare -f holds); VIP4=$VIP4; holds a || holds b"; then
  note "forged VRRPv3 adverts from a LAN host (each node's peer address, priority 255): neither node holds $VIP4 while they last (Q-HA-51)"
else
  note "forged VRRPv3 adverts from a LAN host: a node still holds $VIP4 (fa $(bash -c "$(declare -f holds); VIP4=$VIP4; holds a" && echo yes || echo no), fb $(bash -c "$(declare -f holds); VIP4=$VIP4; holds b" && echo yes || echo no))"
fi
wait $f1 $f2
[ -s "$W/forge.err" ] && note "forge: $(head -c 300 "$W/forge.err")"
note "fa's log on the forged adverts: $(grep -i "fe80::b\|priority\|higher\|invalid\|checksum" "$W/a/log" 2>/dev/null | tail -3 | tr '\n' '|' | head -c 400)"
check "after the forged adverts stop, fa holds the VIP again" waitfor 20 bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"

# Q-HA-51 option B: each node accepts VRRP on lan0 only from the peer's MAC (nft, ether saddr). The same forgery then changes nothing.
if command -v nft >/dev/null; then
  for x in a b; do
    [ $x = a ] && pm=$MB || pm=$MA
    ip netns exec f$x nft -f - <<N
table inet vrrpguard {
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "lan0" meta l4proto 112 ether saddr != $pm counter drop
    }
}
N
  done
  ip netns exec lc python3 -I "$FORGE" br0 fe80::b fe80::a $MA 30 fe80::30:1 8 2>>"$W/forge.err" & f1=$!
  ip netns exec lc python3 -I "$FORGE" br0 fe80::a fe80::b $MB 30 fe80::30:1 8 2>>"$W/forge.err" & f2=$!
  sleep 5
  if bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"; then
    note "the peer's MAC pinned in nft (Q-HA-51 B): the same forgery changes nothing, fa keeps $VIP4; dropped: $(ip netns exec fa nft list counters 2>/dev/null | grep -o 'packets [0-9]*' | head -1; ip netns exec fa nft list chain inet vrrpguard input | grep -o 'packets [0-9]*' | head -1)"
  else
    note "the peer's MAC pinned in nft (Q-HA-51 B): the forgery still took $VIP4 away"
  fi
  wait $f1 $f2
  check "with the peer's MAC pinned, the pair still elects: fa holds the VIP" waitfor 10 bash -c "$(declare -f holds); VIP4=$VIP4; holds a && ! holds b"
  for x in a b; do ip netns exec f$x nft delete table inet vrrpguard; done
fi

note "fa's state changes: $(states a)"
note "fb's state changes: $(states b)"
note "gratuitous ARPs for $VIP4 seen by the client: from fa $(garps $MAC_A), from fb $(garps $MAC_B)"
if [ "$fail" != 0 ]; then echo "--- fa's log"; tail -30 "$W/a/log"; echo "--- fb's log"; tail -30 "$W/b/log"; echo "--- arp"; tail -20 "$W/arp.log"; fi
[ -n "${BED_DEBUG:-}" ] && { echo "--- configtest a"; cat "$W/a/configtest"; echo "--- fa log head"; head -40 "$W/a/log"; }
exit $fail
