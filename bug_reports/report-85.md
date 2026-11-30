# report-85: `dmz_ha_path_damped` is 1 when the path is up, the opposite of its description

- **Status:** fixed on branch
- **Found:** 2026-11-30, the field pair, 2.0.32 and 2.0.38 (the owner's NAT report, related findings)
- **Area:** metrics (`internal/metrics/guard.go`)
- **Requirements:** R-HA-25 (the flap damping and its metrics; R-HA-28, the replication-lag metrics, is planned and not concerned)
- **Severity:** low today; an alert built on the metric would fire on every healthy path.

## What happens

`dmz_ha_path_damped` is 1 on all four HA paths while every path is up and every `dmz_ha_path_penalty` is 0. The metric is
`b2f(p.Damped)`, and the guard's `damped` field is the damped **state** (true = up as the state machine trusts it; ha-guard contract,
`internal/ha/damp` `DampedUp`). The metric's help text says "the path is held not-up while its penalty is above the reuse threshold".

## Expected

Either the metric means "held down by damping" (1 when `raw` is up and `damped` is not), as its help says, or it is renamed for what it is
(`dmz_ha_path_damped_up`); dashboards and alert rules that use it follow.

## Consumers

None to follow: no alert rule (`internal/alerts`), dashboard (`packaging/`, `contrib/`) or spec text reads `dmz_ha_path_damped`; its only
readers are scrapes. `dmzctl ha status` reads the status file itself and already prints the held case as `raw && !damped`.

## Fix and test

The metric keeps its name and takes the meaning its help gives: `internal/metrics/guard.go` exports `raw && !damped` (the guard's
`raw` field is now read). The help text (`internal/metrics/metrics.go`) and docs/admin/OBSERVABILITY.md say it precisely: 1 while the
path is up but damping holds it not-up for decisions (penalty above the reuse threshold, or hold-up), 0 when trusted or down.

TestHAGuard_RHA25_PathDampedMeansHeldNotUp: up and trusted is 0, up but held is 1, down is 0 (the first case fails on the old code,
which exported 1).
