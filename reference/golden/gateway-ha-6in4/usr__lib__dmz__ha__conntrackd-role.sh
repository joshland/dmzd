#!/bin/sh
# dmzd. conntrackd's start-time role step (R-HA-35): ExecStartPost of conntrackd.service, and `dmzctl ha resync` (--print).
# keepalived's notify.sh drives conntrackd on a VRRP transition only; a conntrackd that (re)starts at any
# other moment asks here for what notify.sh asks for in the current state, so idle flows are not lost.
CT="/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf"
PRINT=
[ "${1:-}" = --print ] && PRINT=1
say() {
    logger -t dmz-ha "$1"
    [ -n "$PRINT" ] && echo "$1"
    return 0
}
STATE="$(cat /run/dmz/ha.state 2>/dev/null)"
case "$STATE" in
MASTER|BACKUP) ;;
*)
    say "conntrackd role step: VRRP state ${STATE:-unknown}, nothing to do (keepalived's notify drives conntrackd at its next transition)"
    exit 0
    ;;
esac
i=0
until $CT -s >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 20 ]; then
        say "conntrackd role step: the control socket did not answer within 10 s; no resync (run dmzctl ha resync)"
        exit 0
    fi
    sleep 0.5
done
case "$STATE" in
MASTER)
    if $CT -R; then say "conntrackd role step: MASTER, conntrackd -R (resync internal cache)"; else say "conntrackd -R (resync internal cache) failed"; fi
    if $CT -B; then say "conntrackd role step: MASTER, conntrackd -B (bulk update to peer)"; else say "conntrackd -B (bulk update to peer) failed"; fi
    ;;
BACKUP)
    if $CT -n; then say "conntrackd role step: BACKUP, conntrackd -n (request resync)"; else say "conntrackd -n (request resync) failed"; fi
    ;;
esac
exit 0
