#!/bin/sh
# dmzd. The IPv6 pieces of an HA pair follow the VRRP state: ipv6.sh MASTER|BACKUP|FAULT|STOP
# (SPEC 9.3 R-3.7, 9.4 R-4.6). Safe to run again for the state the node is already in.
log() { printf 'dmz-ha: %s\n' "$*" >> /run/dmz/keepalived.log 2>/dev/null; } # R-HA-56: never the journal directly (Q-HA-53)
case "${1:-}" in
MASTER)
    ip -6 addr replace 2001:470:1f0f:abc::1/64 dev lan0 nodad || log "cannot add the IPv6 gateway address 2001:470:1f0f:abc::1/64 on lan0"
    ip link set he-wan0 up || log "cannot bring he-wan0 up"
    systemctl --no-block start dmz-he-update.timer || log "cannot start dmz-he-update.timer"
    ( /usr/bin/dmzctl ipv6 tunnel update >/dev/null 2>&1 & )     # the tunnel broker learns where the tunnel ends now
    systemctl --no-block restart radvd.service || log "cannot start radvd"
    ;;
BACKUP|FAULT|STOP)
    systemctl --no-block stop radvd.service 2>/dev/null
    ip -6 addr del 2001:470:1f0f:abc::1/64 dev lan0 2>/dev/null
    systemctl --no-block stop dmz-he-update.timer 2>/dev/null
    ip link set he-wan0 down 2>/dev/null
    ;;
esac
exit 0
