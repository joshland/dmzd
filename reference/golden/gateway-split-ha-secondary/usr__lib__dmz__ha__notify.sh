#!/bin/sh
# dmzd. keepalived notify hook of a split-ha node (R-SPLIT-4, R-SPLIT-7): notify.sh <slice> MASTER|BACKUP|FAULT|STOP
# Records the slice's VRRP state for `dmzctl ha status`, the aggregate state, the role history, and drives conntrackd.
SLICE="${1:-}"
STATE="${2:-}"
CT="/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf"
log() { printf 'dmz-ha: %s\n' "$*" >> /run/dmz/keepalived.log 2>/dev/null; } # R-HA-56: never the journal directly (Q-HA-53)
case "$SLICE" in ""|*[!a-z0-9-]*) log "notify: bad slice name '$SLICE'"; exit 0 ;; esac
mkdir -p /run/dmz
SF=/run/dmz/ha.slice.$SLICE
PREV="$(cat $SF 2>/dev/null)"
echo "$STATE" > $SF.$$ && mv -f $SF.$$ $SF
# the aggregate: MASTER while this node carries any slice; FAULT when it carries none and a slice is in FAULT; else BACKUP
AGG=BACKUP
for f in /run/dmz/ha.slice.*; do
    [ -f "$f" ] || continue
    case "$(cat "$f" 2>/dev/null)" in
    MASTER) AGG=MASTER; break ;;
    FAULT) AGG=FAULT ;;
    esac
done
echo "$AGG" > /run/dmz/ha.state.$$ && mv -f /run/dmz/ha.state.$$ /run/dmz/ha.state
CAUSE=vrrp
case "$STATE" in FAULT) CAUSE=fault ;; STOP) CAUSE=stop ;; esac
[ "$(cat /run/dmz/ha.maint 2>/dev/null)" = 1 ] && CAUSE=maintenance
printf '{"ts":%s,"src":"ha","ev":"role","slice":"%s","from":"%s","to":"%s","cause":"%s"}\n' "$(date +%s)" "$SLICE" "${PREV:-none}" "$STATE" "$CAUSE" >> /run/dmz/ha.history
tail -n 100 /run/dmz/ha.history > /run/dmz/ha.history.$$ && mv -f /run/dmz/ha.history.$$ /run/dmz/ha.history
log "VRRP state of slice $SLICE: $STATE (this node: $AGG)"
# R-SPLIT-7: conntrackd runs without an external cache and both nodes send, so the peer's entries are already in this node's kernel table: a slice that moves here
# commits nothing. MASTER tells the peer our flows again; a slice given up (BACKUP) asks the peer for its table.
case "$STATE" in
MASTER)
    out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER of slice $SLICE" 2>&1) || log "dmzctl conn nat-heal failed (R-NAT-9): $(printf %s "$out" | head -c 300)"
    $CT -B || log "conntrackd -B (bulk update to peer) failed"
    ;;
BACKUP)
    $CT -n || log "conntrackd -n (request resync) failed"
    ;;
esac
exit 0
