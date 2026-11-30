# report-85: `dmz_ha_path_damped` is 1 when the path is up, the opposite of its description

- **Status:** open
- **Found:** 2026-11-30, the field pair, 2.0.32 and 2.0.38 (the owner's NAT report, related findings)
- **Area:** metrics (`internal/metrics/guard.go`)
- **Requirements:** R-HA-28 (the HA metrics)
- **Severity:** low today; an alert built on the metric would fire on every healthy path.

## What happens

`dmz_ha_path_damped` is 1 on all four HA paths while every path is up and every `dmz_ha_path_penalty` is 0. The metric is
`b2f(p.Damped)`, and the guard's `damped` field is the damped **state** (true = up as the state machine trusts it; ha-guard contract,
`internal/ha/damp` `DampedUp`). The metric's help text says "the path is held not-up while its penalty is above the reuse threshold".

## Expected

Either the metric means "held down by damping" (1 when `raw` is up and `damped` is not), as its help says, or it is renamed for what it is
(`dmz_ha_path_damped_up`); dashboards and alert rules that use it follow.

## Fix and test

A test naming the R-id with the three cases (up and trusted, up but held, down).
