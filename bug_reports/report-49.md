# report-49: the standalone-to-pair procedure could not be followed (plain apply refused; secrets after the apply)

- **Status:** fixed in 1.40.83 (local KVM proof: tests/vm/flow.py V13; rig proof pending)
- **Found:** 2026-11-22, local KVM scenario V13 (standalone box with a DHCP WAN converted to a shared-WAN pair)
- **Area:** cli (`ha convert`), docs (HA-CONVERT.md)
- **Requirements:** R-HA-2 (convert), R-LINK-5 (renames)
- **Severity:** high: the documented steps fail on the first apply

## What happens

1. HA-CONVERT.md step 8 and the order `dmzctl ha convert` prints said `dmzctl apply`, then `dmzctl confirm`. The pair file adds NICs (`ha0`; on the
   shared shape the WAN becomes `wan0p` with the shared `wan0` on top), so the apply stops with "These interfaces are not named as configured yet".
2. The printed order ran the apply before `dmzctl bootstrap`, which creates the VRRP secret and sync key the apply needs.

## Fix and test

The printed order and the guide: secrets first (`dmzctl bootstrap --no-takeover`), then from the console `dmzctl apply -e dmz_rename_links=true`
(at once, without the rollback timer; `dmzctl restore --last-good` undoes it), then the backup's `bootstrap --join` and `host takeover --rename-links`,
then `ha pair` on both. V13 follows it: 12 checks pass (conversion, pairing, one node active, client through the pair, failover).

Open: applying through the daemon with renames (keeping the rollback timer) is a frozen request.
