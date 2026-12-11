#!/bin/sh
# dmzd (SPEC 9.9.6). The WAN pivot: wan.sh MASTER|BACKUP|FAULT|STOP, called by notify.sh and by keepalived's
# ExecStopPost. Safe to run again in any state.
#   MASTER  macvlan wan0 on uplink0 with the shared MAC, the copied lease at once, the router's neighbour entry, six gratuitous ARPs (R-SW-11), a broadcast ARP request for the gateway that corrects the seeded entry (R-SW-47), five seconds of gateway pings (R-SW-47), dhcpcd
#   others  dhcpcd is stopped WITHOUT a release (dhcpcd -x), wan0 is deleted: the standby sends nothing on the WAN
WAN=wan0
UNDER=uplink0
MAC=02:dd:7a:00:0c:01
RUN=/run/dmz
ENVF=/var/lib/dmz/wan-lease.env
LEASE=/var/lib/dhcpcd/wan0.lease
GARP=/run/dmz/ha.garp
ACK=/run/dmz/ha.ack
PIVOT=/run/dmz/ha.pivot
MIN=5
LAST=$RUN/wan.pivot.at
LATEST=$RUN/wan.latest
BURSTPID=$RUN/ha.burst.pid
DHCPCD="/usr/bin/dhcpcd -f /etc/dmz/dhcpcd-wan.conf"
STATE="${1:-}"
log() { printf 'dmz-ha: %s\n' "$*" >> /run/dmz/keepalived.log 2>/dev/null; } # R-HA-56: never the journal directly (Q-HA-53)
now() { date +%s.%N; }
# R-HA-48: where the time of a pivot goes. tm reads /proc/uptime (a shell builtin read, no fork, 10 ms resolution) and steps writes one journal line with every mark as
# milliseconds after the first; the awk runs after the hot path. The same uptime clock in notify.sh and wan.sh lines up the two.
tm() { read tu _ < /proc/uptime; TL="$TL $1=$tu"; }
steps() { log "wan.sh $STATE steps (ms after start, uptime ${TL# *=}):$(echo "$TL" | awk '{ for (i = 1; i <= NF; i++) { split($i, b, "="); if (i == 1) t = b[2]; printf " %s=+%d", b[1], (b[2] - t) * 1000 } }')"; }
addr() { ip -4 -o addr show dev $WAN scope global 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | head -n 1; }
# R-SW-41: the lease env file is read, never sourced: one key per call, and the value is checked again before use (report-04)
lease_get() { sed -n "s/^$1=//p" $ENVF 2>/dev/null | head -n 1; }
gw() { ip -4 route show default dev $WAN 2>/dev/null | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1; }

# no ARP flux (rig run 106): an interface answers ARP only for the addresses it carries itself, and asks with its own address as the source.
# Without it the underlay answers for the shared address with its own MAC (a second MAC towards the ISP) and wan0 answers for the underlay's.
quiet_arp() {
    for d in "$@"; do
        [ -e /sys/class/net/$d ] || continue
        sysctl -qw net.ipv4.conf.$d.arp_ignore=1 net.ipv4.conf.$d.arp_announce=2 net.ipv4.conf.$d.arp_filter=1 2>/dev/null
    done
}

# R-HA-25 rule 8: a minimum interval between two pivots (MIN seconds, 0 = none). A pivot that comes sooner after the end of the last one waits out the rest and then
# acts on the keepalived state of that moment (notify.sh has written it), so a flap costs one pivot to the state it settled in. STOP is never replaced.
# R-HA-25 rule 8: calls queue on the lock, and each of them used to act on the state it found when its turn came, so a flap that produced N calls produced N pivots
# (N bursts, a reset counter, no journal line: rig run 288, W.SW7/SW8). Every call now takes a ticket before it queues; a call that is no longer the newest MASTER, BACKUP or
# FAULT when its turn comes (or when its wait is over) leaves the pivot to the newer one. STOP is never skipped.
superseded() {
    case "$STATE" in
    MASTER|BACKUP|FAULT) [ "$(cat $LATEST 2>/dev/null)" != "$$" ] ;;
    *) return 1 ;;
    esac
}

pace() {
    [ "$MIN" -gt 0 ] 2>/dev/null || return 0
    [ -r $LAST ] || return 0
    # a pivot to MASTER after a standby pivot has no WAN flap to protect (the interface was already gone: the ISP saw nothing): no wait (rig run 574, 3.5 s of a 12.5 s failover);
    # it still acts on the keepalived state of this moment, as after a wait
    if [ "$STATE" = MASTER ] && [ "$(sed -n 's/^dir=//p' $PIVOT 2>/dev/null | head -n 1)" = standby ]; then
        log "pivot rate limit skipped: the last pivot was a standby pivot, the WAN was not up"
    else
        wait=$(awk -v l="$(cat $LAST)" -v m="$MIN" -v n="$(now)" 'BEGIN { d = l + m - n; if (d < 0) d = 0; if (d > m) d = m; printf "%.2f", d }')
        [ "$wait" != 0.00 ] || return 0
        log "pivot rate limit: the last pivot ended less than ${MIN}s ago, waiting ${wait}s and acting on the state then"
        sleep "$wait"
    fi
    if superseded; then log "pivot $STATE superseded by a newer call during the rate-limit wait"; exit 0; fi
    case "$STATE" in
    MASTER|BACKUP|FAULT)
        cur=$(cat /run/dmz/ha.state 2>/dev/null)
        case "$cur" in MASTER|BACKUP|FAULT) STATE=$cur ;; esac ;;
    esac
}

# announce the underlay's own address from the underlay (its own MAC); not counted in $GARP, that is the WAN address's R-SW-11 count
announce_underlay() {
    ( /usr/bin/arping -U -c 2 -I $UNDER 10.77.5.160 >/dev/null 2>&1 & )
}

# the pivot record: key=value lines for dmzctl ha status; the journal line has the same fields (SPEC 9.9.7)
pivot() {
    dir=$1; t0=$2; leasekind=$3; final=$4
    ack=-; ms=-
    if [ -r $ACK ]; then
        ack=$(cat $ACK)
        ms=$(awk -v a="$ack" -v b="$t0" 'BEGIN { printf "%d", (a - b) * 1000 }')
    fi
    line="dir=$dir notify=$t0 ack=$ack ms=$ms addr=$(addr) gw=$(gw) lease=$leasekind garp=$(cat $GARP 2>/dev/null || echo 0)"
    echo "$line" | tr ' ' '\n' > $PIVOT.$$ && mv -f $PIVOT.$$ $PIVOT
    [ "$final" = 1 ] && log "pivot $line"
}

# R-SW-47: the seeded neighbour entry is only the old active node's word. A broadcast ARP request for the gateway starts with the first frames (a broadcast, never
# unicast to the remembered MAC), the answer's MAC is compared with the entry, and a different one replaces it at once: a provider gateway that changed during the
# failover costs one round trip, not the time the kernel trusts a reachable entry. The request also carries our address and the shared MAC, so it teaches the path too.
verify() {
    i=0; g=$(gw)
    while [ -z "$g" ] && [ $i -lt 20 ]; do sleep 0.25; i=$((i + 1)); g=$(gw); done
    [ -n "$g" ] || return 0
    got=$(/usr/bin/arping -b -f -w 2 -c 2 -I $WAN "$g" 2>/dev/null | awk '/reply from/ { gsub(/[][]/, "", $5); print tolower($5); exit }')
    case $got in
    [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;;
    *) log "gateway $g: no ARP answer to the broadcast request within 2 s"; return 0 ;;
    esac
    have=$(ip neigh show "$g" dev $WAN 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") { print tolower($(i + 1)); exit } }')
    if [ "$have" = "$got" ]; then log "gateway $g: the ARP answer confirms $got"; return 0; fi
    ip neigh replace "$g" lladdr "$got" dev $WAN nud reachable
    log "gateway $g: the ARP answer says $got, the entry was ${have:-none}: replaced"
}

# R-SW-47: five seconds of gateway pings, 0.2 s apart, from the shared MAC. The first frames out teach every bridge and switch on the way where the MAC is now
# (a Proxmox bridge, a Cisco switch), and the first answer is the moment the WAN carries traffic again: one journal line says how long after the notify.
probe() {
    t0=$1
    i=0; g=$(gw)
    while [ -z "$g" ] && [ $i -lt 20 ]; do sleep 0.25; i=$((i + 1)); g=$(gw); done
    [ -n "$g" ] || return 0
    ms=$(ping -n -D -c 25 -i 0.2 -W 1 -I $WAN "$g" 2>/dev/null | awk -v t="$t0" '/bytes from/ { gsub(/[][]/, "", $1); printf "%d", ($1 - t) * 1000; exit }')
    if [ -n "$ms" ]; then log "gateway $g answered $ms ms after the notify"; else log "gateway $g did not answer within 5 s of the pivot"; fi
}

stop_burst() {
    [ -r $BURSTPID ] || return 0
    p=$(cat $BURSTPID)
    pkill -P "$p" 2>/dev/null
    kill "$p" 2>/dev/null
    rm -f $BURSTPID
}

# the gratuitous ARP burst of one pivot, detached: 0 0.2 0.5 1 2 30 seconds after the notify, counted in $GARP
burst() {
    t0=$1; leasekind=$2
    echo $$ > $BURSTPID
    for at in 0 0.2 0.5 1 2 30; do
        d=$(awk -v t="$t0" -v a="$at" -v n="$(now)" 'BEGIN { d = t + a - n; if (d < 0) d = 0; printf "%.2f", d }')
        sleep "$d"
        i=0; ip=$(addr)
        while [ -z "$ip" ] && [ $i -lt 240 ]; do sleep 0.5; i=$((i + 1)); ip=$(addr); done      # a lease from scratch: wait for the address
        if [ -z "$ip" ]; then log "no WAN address after 120 s: no gratuitous ARP at +${at}s"; continue; fi
        /usr/bin/arping -U -c 1 -I $WAN "$ip" >/dev/null 2>&1 || log "arping -U -I $WAN $ip failed"
        echo $(( $(cat $GARP 2>/dev/null || echo 0) + 1 )) > $GARP
        pivot active "$t0" "$leasekind" 0
    done
    pivot active "$t0" "$leasekind" 1
    rm -f $BURSTPID
}

up() {
    tm start
    t0=$(now)
    stop_burst
    ip route del default via 10.20.0.1 dev lan0 table 2000 2>/dev/null    # leaving standby (R-SW-35)
    ( /usr/lib/dmz/time/role.sh MASTER pivot >/dev/null 2>&1 & )    # time sources by role (R-TIME-11)
    echo 0 > $GARP
    rm -f $ACK
    if ! ip link show $WAN >/dev/null 2>&1; then
        ip link add link $UNDER name $WAN address $MAC type macvlan mode private || { log "cannot create $WAN on $UNDER"; return 1; }
    fi
    tm macvlan
    sysctl -qw net.ipv6.conf.$WAN.disable_ipv6=1 2>/dev/null
    quiet_arp $UNDER $WAN                    # before the device is up: it never answers ARP the old way
    # unmanaged by networkd, so systemd-resolved's global LLMNR/mDNS would answer and announce on it: the ISP side stays silent (resolved may be absent)
    resolvectl llmnr $WAN no >/dev/null 2>&1
    resolvectl mdns $WAN no >/dev/null 2>&1
    ip link set $UNDER up
    ip link set dev $WAN address $MAC 2>/dev/null
    ip link set $WAN up
    tm up
    # the copied lease, if it has not expired: address and default route at once, dhcpcd then asks the ISP to confirm it
    leasekind=none
    if [ -r $ENVF ]; then
        LEASE_IP=$(lease_get LEASE_IP); LEASE_PREFIX=$(lease_get LEASE_PREFIX); LEASE_ROUTER=$(lease_get LEASE_ROUTER)
        LEASE_TIME=$(lease_get LEASE_TIME); LEASE_OBTAINED=$(lease_get LEASE_OBTAINED)
        case $LEASE_IP in ''|*[!0-9.]*) LEASE_IP= ;; esac
        case $LEASE_PREFIX in ''|*[!0-9]*|???*) LEASE_PREFIX=24 ;; esac
        [ "$LEASE_PREFIX" -le 32 ] || LEASE_PREFIX=24
        case $LEASE_ROUTER in *[!0-9.]*) LEASE_ROUTER= ;; esac
        case $LEASE_TIME in ''|*[!0-9]*|?????????????*) LEASE_TIME=0 ;; esac
        case $LEASE_OBTAINED in ''|*[!0-9]*|?????????????*) LEASE_OBTAINED=0 ;; esac
        left=$(( LEASE_OBTAINED + LEASE_TIME - $(date +%s) ))
        if [ -n "$LEASE_IP" ] && [ "$left" -gt 10 ]; then
            ip addr replace "$LEASE_IP/${LEASE_PREFIX:-24}" dev $WAN valid_lft $left preferred_lft $left
            tm addr
            [ -n "$LEASE_ROUTER" ] && ip route replace default via "$LEASE_ROUTER" dev $WAN metric 10
            tm route
            # R-SW-47: the router's hardware address as the old active node had it, so the first packet out needs no ARP round trip
            LEASE_ROUTER_MAC=$(lease_get LEASE_ROUTER_MAC)
            case $LEASE_ROUTER_MAC in
            [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f])
                [ -n "$LEASE_ROUTER" ] && ip neigh replace "$LEASE_ROUTER" lladdr "$LEASE_ROUTER_MAC" dev $WAN nud reachable ;;
            esac
            tm neigh
            leasekind=copied
        else
            leasekind=expired
        fi
    fi
    # R-SW-47: the traffic that teaches the bridges and switches on the way where the shared MAC is now starts here, not after dhcpcd has started
    ( exec 9>&-; setsid /usr/lib/dmz/ha/wan.sh _burst "$t0" "$leasekind" >/dev/null 2>&1 & )
    ( exec 9>&-; setsid /usr/lib/dmz/ha/wan.sh _probe "$t0" >/dev/null 2>&1 & )
    ( exec 9>&-; setsid /usr/lib/dmz/ha/wan.sh _verify >/dev/null 2>&1 & )
    tm launched
    # -b: do not wait for the answer (the first ACK can take as long as the ISP wants)
    $DHCPCD -b $WAN || log "dhcpcd did not start on $WAN"
    tm dhcpcd
    steps
    pivot active "$t0" "$leasekind" 0
    announce_underlay
}

down() {
    t0=$(now)
    stop_burst
    had=0
    ip link show $WAN >/dev/null 2>&1 && had=1
    case "$STATE" in BACKUP|FAULT)    # before the WAN goes: no window in which a forwarded packet has no route; one ip call, idempotent (Q-HA-44, R-SW-48)
        ip -force -batch - 2>/dev/null <<EOF
rule del pref 32770
rule add iif lo lookup 2000 pref 32770
rule del pref 32769
rule add from 10.20.0.2 lookup 2000 pref 32769
rule del pref 32771
rule add lookup 2001 pref 32771
route replace default via 10.20.0.1 dev lan0 table 2000
route replace blackhole default table 2001
EOF
        ;; esac
    $DHCPCD -x $WAN >/dev/null 2>&1       # exit, no release: the ISP keeps the lease for the next holder
    ip link del $WAN 2>/dev/null
    rm -f $ACK
    ( /usr/lib/dmz/time/role.sh $STATE pivot >/dev/null 2>&1 & )    # time sources by role (R-TIME-11)
    announce_underlay
    if [ $had = 1 ]; then
        pivoted=1
        t1=$(now)
        line="dir=standby notify=$t0 ack=- ms=$(awk -v a="$t1" -v b="$t0" 'BEGIN { printf "%d", (a - b) * 1000 }') addr=- gw=- lease=- garp=0"
        echo "$line" | tr ' ' '\n' > $PIVOT.$$ && mv -f $PIVOT.$$ $PIVOT
        log "pivot $line"
    fi
}

mkdir -p $RUN /var/lib/dmz
quiet_arp $UNDER                             # every state: the standby's underlay must not answer for any address either
if [ "$STATE" = _burst ]; then burst "$2" "$3"; exit 0; fi
if [ "$STATE" = _probe ]; then probe "$2"; exit 0; fi
if [ "$STATE" = _verify ]; then verify; exit 0; fi
echo $$ > $LATEST
exec 9>$RUN/wan.lock
flock 9
if superseded; then log "pivot $STATE superseded by a newer call"; exit 0; fi
pace
# R-HA-25 rule 8: only a pivot starts the interval; a BACKUP, FAULT or STOP call that finds the WAN already down changed nothing the ISP saw (report-102)
pivoted=0
case "$STATE" in
MASTER) up; pivoted=1 ;;
BACKUP|FAULT|STOP) down ;;
*) echo "usage: wan.sh MASTER|BACKUP|FAULT|STOP" >&2; exit 2 ;;
esac
if [ $pivoted = 1 ]; then now > $LAST.$$ && mv -f $LAST.$$ $LAST; fi
exit 0
