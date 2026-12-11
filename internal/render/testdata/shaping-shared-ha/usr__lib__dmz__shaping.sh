#!/bin/sh
# dmzd. CAKE shaping of the WAN: shaping.sh up | down | role MASTER|BACKUP|FAULT|STOP | reapply
# Egress: CAKE on wan0p at 100mbit. Ingress: wan0p redirects to the IFB device ifb-wan0p (CAKE at 900mbit).
# Safe to run again. With HA only the active node shapes: role and reapply follow the VRRP state (R-HA-40).
WAN=wan0p
IFB=ifb-wan0p
HA=1
STATEFILE=/run/dmz/ha.state
TIMER=dmz-shaping-sample.timer
# R-HA-56 (report-129): with HA, role runs on a VRRP transition, so its lines go to the HA log file and never wait on the journal
log() { if [ "$HA" = 1 ]; then printf 'dmz-shaping: %s\n' "$*" >> /run/dmz/keepalived.log 2>/dev/null; else logger -t dmz-shaping "$*"; fi; }

up() {
    ip link show dev "$WAN" >/dev/null 2>&1 || { log "$WAN is not there: not shaping"; return 1; }
    ip link show dev "$IFB" >/dev/null 2>&1 || ip link add name "$IFB" type ifb || { log "cannot create $IFB"; return 1; }
    ip link set dev "$IFB" up || return 1
    tc qdisc replace dev "$WAN" root cake bandwidth 100mbit overhead 38 nonat dual-srchost || { log "egress cake on $WAN failed"; return 1; }
    tc qdisc replace dev "$IFB" root cake bandwidth 900mbit overhead 38 nonat dual-dsthost ingress || { log "ingress cake on $IFB failed"; return 1; }
    tc qdisc replace dev "$WAN" handle ffff: ingress || return 1
    tc filter del dev "$WAN" parent ffff: 2>/dev/null
    tc filter add dev "$WAN" parent ffff: protocol all prio 10 matchall action mirred egress redirect dev "$IFB" || { log "ingress redirect failed"; return 1; }
    systemctl --no-block start "$TIMER" 2>/dev/null
    log "shaping $WAN: up 100mbit, down 900mbit"
}

down() {
    systemctl --no-block stop "$TIMER" 2>/dev/null
    tc qdisc del dev "$WAN" root 2>/dev/null
    tc qdisc del dev "$WAN" ingress 2>/dev/null
    ip link del dev "$IFB" 2>/dev/null
    return 0
}

case "${1:-}" in
up) up ;;
down) down ;;
role)
    case "${2:-}" in
    MASTER) up ;;
    BACKUP|FAULT|STOP) down ;;
    esac
    ;;
reapply)
    if [ "$HA" = 1 ]; then
        if [ "$(cat "$STATEFILE" 2>/dev/null)" = MASTER ]; then up; else down; fi
    else
        up
    fi
    ;;
*) echo "usage: $0 up|down|role STATE|reapply" >&2; exit 2 ;;
esac
