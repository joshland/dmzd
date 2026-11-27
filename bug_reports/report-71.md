# report-71: bird's start and reload cannot rewrite the BGP role file (read-only /etc in bird.service)

- **Status:** fixed in 2.0.19 (rig-1 H run 929: no read-only error, H1.prepend and H1.default-prepend pass; the role file now follows the VRRP state, which makes the apply non-idempotent on a node whose state differs from its role: Q-RTG-5)
- **Found:** 2026-11-27, rig run 917 (2.0.18), phase H, hosta's journal
- **Area:** routing (BGP under HA)
- **Requirements:** R-RTG-8
- **Severity:** medium. After a bird restart or reload, for example by an apply on a promoted standby, a node can announce the wrong role. The MASTER then keeps its AS-path prepend until the next VRRP change.

## What happens

dmzd's drop-in `bird.service.d/dmz-ha.conf` runs `/usr/lib/dmz/ha/bird-gate.sh` as `ExecStartPost` and `ExecReload`. Under BGP with HA the gate rewrites
`/etc/bird/dmz-role.conf` from the VRRP state, then runs `birdc configure`. On the rig, bird.service runs its commands with `/etc` read-only, and the gate's write failed:

    bird-gate.sh: line 9: /etc/bird/dmz-role.conf.new: Read-only file system

This happened at bird's start (16:53:51) and at the reload in the apply (16:53:59). Only keepalived's notify call to the gate ever updated the file. In run 917 the
H1.prepend failures were the harness checking before hosta was MASTER (16:54:05), not this defect; the defect was found in the same log.

## Expected

R-RTG-8: the gate, run by keepalived's notify and by bird's reload, rewrites the role file atomically from the VRRP state.

## Fix

The drop-in uses `ExecStartPost=-+` and `ExecReload=-+`: "+" runs the gate with full privileges outside the unit's sandbox and user, and "-" still ignores its exit status.
Test: `TestRouting_RRTG8_GateRunsOutsideBirdsSandbox`, which fails on the old output. Goldens: 2 drop-ins (GOLDEN-CHANGES.md).
