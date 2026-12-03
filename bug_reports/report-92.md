# report-92: AL-WAN-1 fires all day on the standby of a shared-WAN pair

- **Status:** fixed in 2.0.60 (rig proof pending)
- **Found:** 2026-12-02, field pair x762, from Prometheus (INV-6)
- **Area:** alerts
- **Requirements:** R-ALERT-12 (new), R-ALERT-10
- **Severity:** medium (a critical alert that is always on teaches the operator to ignore alerts)

## What happens
On dmzd-1, the standby of a shared-WAN pair, `dmz_link_present{iface="wan0"}` is 0 by design (the peer holds the shared WAN, `dmz_ha_wan_holder{holder="peer"}`). The `WANLink` rule reads that as "the WAN interface does not exist" and raises AL-WAN-1 (critical) for as long as the node is a standby. The owner confirmed the pair was operating normally.

## Expected
No AL-WAN-1 on a node whose peer holds the WAN. It fires on the holder and on a node outside a pair.

## Reproduction
Query `dmz_alert_firing{id="AL-WAN-1"}` on a shared-WAN standby; or `go test ./internal/alerts -run RALERT12`.

## Where in the code
`internal/alerts/rules.go`, `WANLink`.

## Fix and test
`WANLink` returns nothing while `dmz_ha_wan_holder{holder="peer"}` is 1. `TestWANLinkRule_RALERT12_StandbyOfASharedWANIsQuiet`.

## Related decisions
R-ALERT-10 (the lease alert already treats a shared standby as normal).
