# report-94: an apply on a node whose `inet dmz` table is gone loads the hold ruleset and never the main one

- **Status:** fixed in 2.0.65 (rig proof pending: `rig-fed-1a-stage` phase `stage1` after a `proof` run must pass `dmzctl test` rules.loaded)
- **Found:** 2026-12-03, rig-fed-1a, run 1165 (phase `stage1` straight after the `proof` phase's dead-man had deleted `table inet dmz`); Fedora 45, dmzd 2.0.64
- **Area:** apply (hold, firewall component)
- **Requirements:** R-APPLY-13
- **Severity:** medium: the box keeps the hold ruleset (WAN ssh and little else) instead of its firewall and NAT until the next boot or the next change of the ruleset file

## What happens

The table `inet dmz` is absent (a dead-man or an operator ran `nft delete table inet dmz` or `nft flush ruleset`) while `/etc/dmz/nftables.nft` is still on disk and current. `dmzctl apply` loads the hold ruleset (step 7) and finds nothing to change in the main ruleset file, so
`reload nftables` is never notified. The apply is confirmed; `dmzctl test` fails `rules.loaded` (antispoof, output, drop_log, postrouting, nat_guard missing) and `nat.loaded`.

## Expected

After an apply the loaded ruleset is the rendered one.

## Reproduction

`nft delete table inet dmz; dmzctl apply` on a node whose configuration is unchanged; `dmzctl test`.

## Where in the code

`internal/apply/engine.go`, step 7 (the hold) and the firewall component's notify.

## Fix and test

When step 7 loads the hold, the apply notifies `reload nftables` before the firewall component. TestHold_RAPPLY13_MainRulesetFollowsALoadedHold (table gone: loaded after the hold; table present: not run).
The harness's dead-man (`tests/rig/fed_stage.py`) leaves `/etc/dmz/nftables.nft` behind, which is what exposed it.

## Related decisions

None.
