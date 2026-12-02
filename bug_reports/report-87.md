# report-87: a rolled-back first apply leaves the new ruleset loaded (`table inet dmz`) while its files are gone

- **Status:** fixed in 2.0.51 (rig proof pending)
- **Found:** 2026-12-02, the local KVM bed, Fedora 45 guest (tests/rig/fed_stage.py phase `proof`, block A); also reads so in the code, so it is not Fedora specific
- **Area:** apply (`Manager.rollback`, internal/apply/manager.go)
- **Requirements:** R-APPLY-52, R-APPLY-53 (the timer rolls back to the snapshot)
- **Severity:** medium: after an unconfirmed first apply the node runs a firewall that no file describes; interface names, NAT and forwarding in it belong to the document that was rolled back

## What happens

On a box that has no `/etc/nftables.conf` (dmzd never applied), `dmzctl apply --window 1` through the daemon loads `table inet dmz`; nobody confirms; the daemon logs
"rolling back: the apply was not confirmed in time", restores every file (`/etc/systemd/network` is as before, `dmzctl converged` lists the files as differing) and
removes `/etc/nftables.conf`, but `nft list tables` still prints `table inet dmz` three minutes later. The ruleset of the rolled-back apply keeps filtering.

## Expected

After a rollback the kernel ruleset is the one the snapshot had: for a box that had no dmz table, none. `manager.go` deletes the `reload nftables` notification when
`/etc/nftables.conf` does not exist, with the comment "there is nothing to load back"; that leaves the loaded table in place instead of removing it.

## Reproduction

Fedora 45 or Arch, no prior dmzd state, `dmzd serve` running, `dmzctl apply --window 1`, wait 70 s, `nft list tables`.

## Where in the code

`internal/apply/manager.go` around line 506 (`delete(notify, "reload nftables")`); `TestRollbackOnTimeout_RAPPLY53` asserts only that nothing is reloaded from the missing file.

## Fix and test

Fixed in 2.0.51: when the snapshot had no `/etc/nftables.conf`, `Manager.rollback` runs `nft delete table inet dmz` after the handlers (R-APPLY-53). Test: TestRollbackOnTimeout_RAPPLY53_FirstApplyRemovesTheTable (fails on 2.0.50: no delete; a box with the file reloads it and deletes nothing). The takeover hold ruleset is unaffected: it is removed by the takeover rollback script (R-CLI-52), which already deletes the same table.

## Related decisions

none. tests/rig/fed_stage.py (FD.PROOF.A.table) reports it on every run until it is fixed.
