#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# keepalived under CPU starvation and pauses (the keepalived baseline of docs/dev/ELECTOR-TORTURE.md layer 4; owner, 2026-12-10: "we need some
# torture testing for the keeplived behaviors ... make the firewall become cpu starved and then test the failover").
# The bed of bed.sh (two firewalls, IPv6 link-local VRRPv3, the IPv4 VIP excluded) with each firewall's keepalived in a cgroup of its own. A referee
# samples every 50 ms which firewall holds the IPv4 VIP; each case reports the time with two holders (dual) and with none (gap). Cases on the
# MASTER fa: its keepalived capped at 0.1 % of one CPU; outweighed 10000 to 1 by busy loops on every CPU; frozen (SIGSTOP of both keepalived
# processes) for 2, 5 and 10 s. Checks: a cap or a pause shorter than the master-down interval (3 adverts plus skew, about 3.4 s) moves nothing,
# and after every case fa alone holds the VIP again. The dual and gap times are recorded, not judged: they are the budget keepalive-dmzd must meet.
# Needs a delegated cgroup: run as
#   systemd-run --user --scope -q -p Delegate=yes -- unshare -Urnm tests/keepalived6/starve.sh
# (tests/test_keepalived6_bed.py does). Exits 77 (skip) when it cannot run.
set -u
KA=${KEEPALIVED:-/usr/bin/keepalived}
[ -x "$KA" ] || { echo "SKIP keepalived missing"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
CG=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup | head -1)
mkdir -p "$CG/ctl" 2>/dev/null && echo $$ > "$CG/ctl/cgroup.procs" 2>/dev/null && echo "+cpu" > "$CG/cgroup.subtree_control" 2>/dev/null ||
  { echo "SKIP no delegated cgroup with the cpu controller at $CG (run it under systemd-run --user --scope -p Delegate=yes)"; exit 77; }
W=$(mktemp -d)
cleanup() {
  for p in "$W"/*/ka.pid "$W"/*/vrrp.pid; do kill -CONT $(cat "$p" 2>/dev/null) 2>/dev/null; done
  pkill -9 -x keepalived 2>/dev/null; kill $SAMPLER $HOGS 2>/dev/null
  for g in fa fb hog; do [ -d "$CG/$g" ] && { cat "$CG/$g/cgroup.procs" 2>/dev/null | xargs -r kill -9 2>/dev/null; sleep 0.2; rmdir "$CG/$g"; }; done
  rm -rf "$W"
}
SAMPLER=; HOGS=; trap cleanup EXIT
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
note() { echo "INFO $*"; }
waitfor() { local n=$1; shift; for i in $(seq $((n*10))); do "$@" && return 0; sleep 0.1; done; "$@"; }

VIP4=10.30.0.1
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
conf a b 150; conf b a 100
for g in fa fb hog; do mkdir -p "$CG/$g"; done
start() { # x: keepalived in cgroup f<x>, its own /run
  ( echo $BASHPID > "$CG/f$1/cgroup.procs"
    exec ip netns exec f$1 unshare -m bash -c "mount -t tmpfs t /run; exec $KA -n -l -D -P -f $W/$1/keepalived.conf -p $W/$1/ka.pid -r $W/$1/vrrp.pid" ) >>"$W/$1/log" 2>&1 &
}
holds() { ip -n f$1 -4 addr show dev lan0 2>/dev/null | grep -q "inet $VIP4/"; }
only_a() { holds a && ! holds b; }

# The referee: one line per 50 ms, "<ms> <fa holds 0|1> <fb holds 0|1>".
( t0=$(date +%s%3N); while :; do
    a=0; b=0; holds a && a=1; holds b && b=1
    echo "$(( $(date +%s%3N) - t0 )) $a $b"; sleep 0.05
  done ) > "$W/ref" 2>/dev/null &
SAMPLER=$!
now() { tail -1 "$W/ref" | cut -d' ' -f1; }
# window <from-ms> <to-ms>: "dual <ms> gap <ms> fb <0|1>" (fb: fb held the VIP at some point)
window() { awk -v f=$1 -v t=$2 'NR>1 && $1>=f && $1<=t { d=$1-p; if (pa&&pb) dual+=d; if (!pa&&!pb) gap+=d; if ($3) fb=1 } { p=$1; pa=$2; pb=$3 }
  END { printf "dual %d gap %d fb %d\n", dual, gap, fb }' "$W/ref"; }
# what fa's keepalived logged since a mark, without the announcements
mark() { wc -l < "$W/a/log"; }
fa_said() { tail -n +$(( $1 + 1 )) "$W/a/log" | grep -v "Sending\|queueing" | sed 's/^.*2026: //' | sort | uniq -c | sort -rn | head -6 | tr -s ' ' | tr '\n' ';'; }
# nothing moved: no dual hold, fb never held the VIP, and fa's keepalived logged no state change since the mark. A gap alone is not judged:
# the referee samples with `ip`, which runs late on a loaded machine (117 ms under make check), and fa holding the VIP throughout is in its log.
calm() { local r=$1 m=$2; set -- $r; [ "$2" = 0 ] && [ "$6" = 0 ] && ! tail -n +$(( m + 1 )) "$W/a/log" | grep -q "Entering"; }
pids_a() { cat "$W/a/ka.pid" "$W/a/vrrp.pid" 2>/dev/null; }

start a; start b
check "fa, the higher priority, holds the VIP alone" waitfor 20 only_a
settle() { check "$1: afterwards fa alone holds the VIP again" waitfor 25 only_a; sleep 3; }

# A. fa's keepalived capped at 0.1 % of one CPU (1 ms in every second) for 20 s.
m=$(mark); t=$(now); echo "1000 1000000" > "$CG/fa/cpu.max"; sleep 20; echo "max 100000" > "$CG/fa/cpu.max"; sleep 2; r=$(window $t $(now))
note "A: fa's keepalived capped at 0.1 % of a CPU for 20 s: $r (ms); fa logged: $(fa_said $m)"
check "A: keepalived needs less than 0.1 % of a CPU: the cap moves nothing" calm "$r" $m
settle A

# B. fa's keepalived outweighed: weight 1 against 10000 for busy loops on every CPU, for 20 s.
echo 1 > "$CG/fa/cpu.weight"; echo 10000 > "$CG/hog/cpu.weight"
m=$(mark); t=$(now); HOGS=
for i in $(seq $(( $(nproc) * 2 ))); do ( echo $BASHPID > "$CG/hog/cgroup.procs"; exec sh -c 'while :; do :; done' ) & HOGS="$HOGS $!"; done
sleep 20; kill $HOGS 2>/dev/null; wait $HOGS 2>/dev/null; HOGS=; echo 100 > "$CG/fa/cpu.weight"; sleep 2; r=$(window $t $(now))
note "B: fa's keepalived at weight 1 against $(( $(nproc) * 2 )) busy loops at weight 10000 for 20 s: $r (ms)"
# B depends on how fast this machine's scheduler serves weight 1 against the loops (issue dmzd#7: a busy development machine moves the VIP
# for seconds): it is judged only on a quiet bed (KA_STRICT=1) and otherwise recorded, as the dual and gap times are.
if [ -n "${KA_STRICT:-}" ]; then
  check "B: outweighed 10000 to 1 on a full machine, keepalived still advertises in time: nothing moves" calm "$r" $m
else
  calm "$r" $m && echo "PASS B: outweighed 10000 to 1: nothing moved" || note "B: not judged without KA_STRICT=1 (machine-dependent): $r"
fi
settle B

# C. fa's keepalived frozen (SIGSTOP of the parent and the VRRP child): a hung MASTER keeps its addresses, so the peer's takeover is a dual hold.
for s in 2 5 10; do
  m=$(mark); t=$(now); kill -STOP $(pids_a); sleep $s; kill -CONT $(pids_a); sleep 4; r=$(window $t $(now))
  note "C: fa's keepalived frozen ${s} s: $r (ms)"
  [ $s = 2 ] && check "C: a 2 s freeze, under the master-down interval, moves nothing" calm "$r" $m
  [ $s != 2 ] && check "C: a ${s} s freeze: fb takes over (fb held the VIP)" bash -c "[[ '$r' == *'fb 1' ]]"
  settle "C ${s} s"
done

[ "$fail" != 0 ] && { echo "--- fa log"; tail -30 "$W/a/log"; }
exit $fail
