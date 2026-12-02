# report-91: dropping `routing:` leaves bird.service enabled and failing at the next boot

- **Status:** open (cause read from the rig run only; the node's `journalctl -u bird` was not captured)
- **Found:** 2026-12-02, rig-fed-1a, run 1112 (tests/rig/fed_stage.py phase `post`, after stage 2 had applied `routing.bgp` and stage 1 had re-applied a document without it); Fedora 45, dmzd 2.0.50
- **Area:** apply (BIRD component, R-RTG-11, R-APPLY-38)
- **Requirements:** R-RTG-11 (dmzd owns BIRD's main configuration while `routing:` is used), R-DOC boot findings (AL-BOOT-4)
- **Severity:** low: the box works, but a failed unit and a doctor DEFECT (`boot AL-BOOT-4`, exit 2) after the first reboot

## What happens

Apply a document with `routing.bgp` (bird installed by dnf, `bird.service` enabled and active, `/etc/bird/dmz-bird.conf` written and `/etc/bird.conf` linked to it). Apply a document without `routing:` (the file is
removed as stale). After the next reboot `systemctl --failed` lists `bird.service` (loaded failed failed) and `dmzctl doctor` exits 2 with `boot [AL-BOOT-4] bird.service failed during startup`.

## Expected

When the configuration stops using routing, dmzd stops and disables the units it enabled for it (as it does for kea and dnsdist when their feature goes), or leaves a configuration that starts.

## Reproduction

Fedora 45 with dmzd: apply with `routing.bgp`, confirm; apply without it, confirm; reboot; `systemctl --failed; dmzctl doctor`.

## Where in the code

The bird component of the engine (internal/apply/component.go: `birdLink`, the service convergence list in engine.go): the unit is converged only while the component is present.

## Fix and test

Open: a test with the recording runner that a document without `routing:` after one with it stops and disables `bird.service`, and removes the `/etc/bird.conf` link (TestBird_RRTG11_RoutingRemovedStopsBird).

## Related decisions

none.
