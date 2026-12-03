# report-93: a WAN outage of 5 minutes on an HA node raises no alert and leaves no metric

- **Status:** fixed in 2.0.60 (rig proof pending)
- **Found:** 2026-12-02, field pair x762 (INV-6)
- **Area:** alerts, observability
- **Requirements:** R-ALERT-13 (new)
- **Severity:** medium

## What happens
Twice in one night the WAN gateway stopped answering for 5 to 6 minutes. keepalived's `dmz_wan_check` failed and lowered the priority (150 to 90), as designed, but nothing reached Prometheus: no alert fired (AL-WAN-1 needs a lost carrier, AL-WAN-2 a lost lease) and no metric moved (`dmz_ha_state` stayed MASTER). Only the journal recorded it.

## Expected
A sustained gateway outage on an HA node is an alert.

## Reproduction
Block the gateway's ICMP on a pair's WAN for two minutes; compare `dmz_alert_firing`.

## Where in the code
`internal/alerts/wan.go`, `internal/addrwatch/gateway.go`, `internal/api/observe.go`.

## Fix and test
AL-WAN-3: a background ping of the WAN gateway every 5 s, critical after 60 s. `TestWANGatewayConds_RALERT13`, `TestGateway_RALERT13_PingsTheGatewayOfAnHANode`. Not done: a gauge for keepalived's effective priority (it is not readable without a keepalived data dump).

## Related decisions
INV-6.
