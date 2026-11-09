#!/bin/sh
# dmzd. Enable the dmz_* BIRD protocols on the VRRP MASTER,
# disable them elsewhere (state file written by notify.sh).
STATE="$(cat /run/dmz/ha.state 2>/dev/null || echo BACKUP)"
if [ "$STATE" = MASTER ]; then CMD=enable; else CMD=disable; fi
birdc "$CMD" "dmz_*" >/dev/null 2>&1 || true
exit 0
