#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# keepalived with a stuck journal (owner, 2026-12-10: "If we lose disk, can we still successfully failover?"). journald blocked on a dead disk
# stops reading its syslog socket; once the box's other loggers fill the socket's queue (512 messages), every syslog(3) call blocks. The bed of
# bed.sh (two firewalls, IPv6 link-local VRRPv3, the IPv4 VIP excluded), keepalived logging to syslog, and per firewall a stand-in journal
# (jd.py) that can be made to stop reading with its queue full. A referee samples every 50 ms which firewall holds the IPv4 VIP.
# Cases: A. the MASTER fa's journal stuck for 20 s (steady state); B. the BACKUP fb's journal stuck, then fa killed: does fb take over, and
# after the journal reads again?; C. fa's journal stuck, then fa stopped cleanly (SIGTERM).
# KA_LOG chooses keepalived's logging. Through syslog (the distro default, KEEPALIVED_OPTIONS="-D", what dmzd runs today) the cases are
# reported as FINDING lines, not judged (2026-12-11: with -D a steady MASTER blocks and the peer takes over beside it, 14 s of dual hold; a
# BACKUP never takes over; a clean stop never releases the VIP). With syslog off (-G -l, the console to a file) every case is checked.
# Run as `unshare -Urnm tests/keepalived6/journal.sh` (tests/test_keepalived6_bed.py does, with KA_LOG="-D -G -l"). Exits 77 (skip) when it
# cannot run.
set -u
KA=${KEEPALIVED:-/usr/bin/keepalived}
KA_LOG=${KA_LOG--D}   # the distro default (/etc/sysconfig/keepalived on Fedora and Arch: KEEPALIVED_OPTIONS="-D"); KA_LOG= for plain logging
JD=$(cd "$(dirname "$0")" && pwd)/jd.py
[ -x "$KA" ] || { echo "SKIP keepalived missing"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
W=$(mktemp -d)
cleanup() {
  pkill -9 -x keepalived 2>/dev/null; kill $SAMPLER 2>/dev/null
  for p in "$W"/*/jd.pid; do kill -9 $(cat "$p" 2>/dev/null) 2>/dev/null; done
  rm -rf "$W"
}
SAMPLER=; trap cleanup EXIT
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
note() { echo "INFO $*"; }
SYSLOG=1; [[ " $KA_LOG " == *" -G "* ]] && SYSLOG=
# judge: a check with syslog off; a reported FINDING through syslog
judge() { if [ -n "$SYSLOG" ]; then if "${@:2}" >/dev/null 2>&1; then echo "INFO holds through syslog: $1"; else echo "FINDING through syslog: $1 does not hold"; fi; else check "$@"; fi; }
waitfor() { local n=$1; shift; for i in $(seq $((n*10))); do "$@" && return 0; sleep 0.1; done; "$@"; }

VIP4=10.31.0.1
ip netns add fa && ip netns add fb && ip netns add lc || { echo "SKIP no network namespaces"; exit 77; }
ip -n lc link add br0 type bridge; ip -n lc link set br0 up; ip -n lc link set lo up
for x in a b; do
  ip link add lan0 netns f$x type veth peer name p$x netns lc
  ip -n lc link set p$x master br0; ip -n lc link set p$x up
  ip -n f$x link set lo up
  ip netns exec f$x sysctl -qw net.ipv6.conf.lan0.addr_gen_mode=1
  ip -n f$x addr add fe80::$x/64 dev lan0
  ip -n f$x link set lan0 up
done
sleep 2   # DAD

conf() { # me peer priority
  mkdir -p "$W/$1"
  cat > "$W/$1/keepalived.conf" <<C
global_defs {
    router_id fw-$1
}
vrrp_instance lan {
    state BACKUP
    interface lan0
    virtual_router_id 31
    priority $3
    advert_int 1
    native_ipv6
    unicast_src_ip fe80::$1
    unicast_peer {
        fe80::$2
    }
    virtual_ipaddress {
        fe80::31:1/64
    }
    virtual_ipaddress_excluded {
        $VIP4/24 dev lan0
    }
}
C
}
conf a b 150; conf b a 100
start() { # x: keepalived logging to syslog, a stand-in journal at /dev/log's target in its own /run
  rm -f "$W/$1/stuck"
  ip netns exec f$1 unshare -m bash -c "mount -t tmpfs t /run; python3 -I $JD /run/systemd/journal/dev-log $W/$1/syslog $W/$1/stuck & echo \$! > $W/$1/jd.pid
    for i in \$(seq 50); do [ -S /run/systemd/journal/dev-log ] && break; sleep 0.1; done
    exec $KA -n $KA_LOG -P -f $W/$1/keepalived.conf -p $W/$1/ka.pid -r $W/$1/vrrp.pid" >>"$W/$1/log" 2>&1 &
}
stop_jd() { kill -9 $(cat "$W/$1/jd.pid" 2>/dev/null) 2>/dev/null; }
stuck() { touch "$W/$1/stuck"; waitfor 5 grep -q "jd: stuck" "$W/$1/syslog"; }
unstick() { rm -f "$W/$1/stuck"; }
holds() { ip -n f$1 -4 addr show dev lan0 2>/dev/null | grep -q "inet $VIP4/"; }
only_a() { holds a && ! holds b; }
only_b() { holds b && ! holds a; }
running() { kill -0 $(cat "$W/$1/vrrp.pid" 2>/dev/null) 2>/dev/null; }

( t0=$(date +%s%3N); while :; do
    a=0; b=0; holds a && a=1; holds b && b=1
    echo "$(( $(date +%s%3N) - t0 )) $a $b"; sleep 0.05
  done ) > "$W/ref" 2>/dev/null &
SAMPLER=$!
now() { tail -1 "$W/ref" | cut -d' ' -f1; }
window() { awk -v f=$1 -v t=$2 'NR>1 && $1>=f && $1<=t { d=$1-p; if (pa&&pb) dual+=d; if (!pa&&!pb) gap+=d; if ($3) fb=1 } { p=$1; pa=$2; pb=$3 }
  END { printf "dual %d gap %d fb %d\n", dual, gap, fb }' "$W/ref"; }
# first <from-ms> <column 2|3>: ms from <from> until the column first reads 1, or "never"
first() { awk -v f=$1 -v c=$2 '$1>=f && $c==1 { print $1-f; found=1; exit } END { if (!found) print "never" }' "$W/ref"; }

start a; start b
[ -n "$SYSLOG" ] && check "keepalived logs to the stand-in journal" waitfor 10 grep -q "Keepalived" "$W/a/syslog"
[ -z "$SYSLOG" ] && check "with syslog off keepalived sends nothing to the journal" bash -c "sleep 3; ! grep -q Keepalived '$W/a/syslog'"
check "fa, the higher priority, holds the VIP alone" waitfor 20 only_a
sleep 3

# A. the MASTER's journal stuck for 20 s, nothing else happening
t=$(now); stuck a; sleep 20; r=$(window $t $(now))
note "A: fa's (MASTER) journal stuck and full for 20 s: $r (ms)"
judge "A: a stuck journal on a steady MASTER moves nothing" bash -c "[[ '$r' == 'dual 0 '*'fb 0' ]]"
unstick a; sleep 2
check "A: afterwards fa alone holds the VIP" waitfor 10 only_a

# B. the BACKUP's journal stuck, then the MASTER killed (parent and VRRP child: nothing of fa removes the VIP, so take it away by hand, as a
# dead node's would be)
stuck b; sleep 1
t=$(now); kill -9 $(cat "$W/a/ka.pid") $(cat "$W/a/vrrp.pid"); ip -n fa addr del $VIP4/24 dev lan0 2>/dev/null
sleep 15; tb=$(first $t 3)
note "B: fb's journal stuck, fa killed: fb holds the VIP after ${tb} ms (fb's keepalived running: $(running b && echo yes || echo no))"
judge "B: a BACKUP with a stuck journal takes over within 5 s" bash -c "[ '$tb' != never ] && [ '$tb' -le 5000 ]"
t2=$(now); unstick b; sleep 8; tb2=$(first $t2 3)
note "B: fb's journal reads again: fb holds the VIP ${tb2} ms after that"
check "B: once its journal reads again fb holds the VIP" waitfor 5 only_b
stop_jd a; start a
check "B: fa comes back and takes the VIP again (preempt)" waitfor 25 only_a
sleep 3

# C. the MASTER's journal stuck, then a clean stop (SIGTERM): keepalived logs its shutdown, sends priority 0 and removes its addresses
stuck a; sleep 1
t=$(now); kill -TERM $(cat "$W/a/ka.pid"); sleep 10
ta=$(awk -v f=$t '$1>=f && $2==0 { print $1-f; found=1; exit } END { if (!found) print "never" }' "$W/ref"); tb=$(first $t 3)
note "C: fa's journal stuck, SIGTERM: fa released the VIP after ${ta} ms, fb holds it after ${tb} ms (fa's keepalived still running: $(running a && echo yes || echo no))"
judge "C: a clean stop with a stuck journal releases the VIP within 1 s, and fb holds it within 2 s" bash -c "[ '$ta' != never ] && [ '$ta' -le 1000 ] && [ '$tb' != never ] && [ '$tb' -le 2000 ]"
unstick a; sleep 5
note "C: fa's journal reads again: fa still running: $(running a && echo yes || echo no); holders: fa $(holds a && echo 1 || echo 0) fb $(holds b && echo 1 || echo 0)"
check "C: in the end fb alone holds the VIP" waitfor 10 only_b

[ "$fail" != 0 ] && { echo "--- fa syslog"; tail -20 "$W/a/syslog"; echo "--- fb syslog"; tail -20 "$W/b/syslog"; }
exit $fail
