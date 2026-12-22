# report-171: Routes a BGP neighbour sends outside its zone's allow set are refused silently

**Status:** open
**Found:** 2026-12-21, on a field unit (2.5.14), VIP-HA primary: no route of its WireGuard mesh neighbour reached the kernel
**Issue:** -
**Area:** routing status (`dmzctl routing status`), the doctor, the alert engine (`internal/alerts`), the exporter (R-RTG-10)
**Requirements:** R-RTG-10, R-RTG-15, R-RTG-16 (Q-RTG-8); the fix needs a requirement (see Fix)
**Severity:** high: routes to whole remote sites vanish and nothing that an admin reads at run time says so

## What happens

A neighbour on a zone had `accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]`; the zone's `remote_networks` allow set is two /24s.
Q-RTG-8 makes the zone the ceiling: the import is rendered as `if ! (net ~ [ <the zone's allow>+ ]) then reject;`. The neighbour sent five
prefixes, all outside the allow set: BIRD counts them (`Import updates: 5 received, 5 filtered`, `0 imported`), and the kernel has none.

The behaviour is as decided (Q-RTG-8: the zone is the guarantee, `accept:` the loss limiter). The defect is that the refusal is invisible
where an admin looks:

- `dmzctl routing status` shows the session Established and a route count for `master4`; it does not show, per neighbour, how many routes
  came in and how many were refused.
- `dmzctl validate` prints a note (`accept narrowed to the remote_networks allow set of zone lan0: ... -> nothing on this zone`). It is a
  warning at validation time about the configuration, not about what the peer sends; the admin read it as noise.
- The exporter already writes `dmz_bgp_import_filtered_total` per neighbour, but no alert, doctor check or status line reads it.

So a peer that starts announcing a new site (or a box that gained the zone ceiling in 2.1.87) loses those routes with no signal.

## Expected

A route a neighbour sends and the import refuses is shown where the session is shown, with the reason class (outside the zone's allow set,
the zone's deny, another zone's remote network, this box's own network, martian, default), and a lasting refusal raises an alert that names
the neighbour and says the fix (add the network to the zone's `remote_networks` or `accept:`, or ask the peer to stop announcing it).

## Reproduction

A zone with `remote_networks: [10.12.1.0/24]`, a neighbour on it with `accept: [10.0.0.0/8]`, the peer announcing 10.77.0.0/16:
`birdc show protocols all dmzbgp_<n>` shows it filtered; `dmzctl routing status`, `dmzctl doctor` and the alerts say nothing.

## Where in the code

`internal/render` (the import filter, R-RTG-15), `internal/metrics` (the BGP collector, `dmz_bgp_import_filtered_total`),
`internal/alerts` (AL-RTG-1 only), the `routing status` command.

## Fix and test

To settle with the owner (a decision record if the shape is not obvious):
1. `dmzctl routing status`: per neighbour `received`, `imported`, `refused` (BIRD's route change stats).
2. The refused routes by name: render `import keep filtered on;` per BGP channel, so `birdc show route filtered protocol dmzbgp_<n>` lists
   them, and status prints the first few with the rule that refused each (the guard sets and the zone's allow are known to the renderer).
   Cost: BIRD keeps the refused routes in memory, bounded by the import limit (R-RTG-13 counts accepted routes only; a receive limit may
   be wanted beside it).
3. An alert (AL-RTG-n, warning) when a neighbour's refused count stays above zero for some minutes, with the neighbour and the fix; a doctor
   line for the same.
Tests: a netns BIRD test with a peer that announces one prefix inside and one outside the allow set (status shows 1 refused, the alert
fires); render tests for `import keep filtered`.

## Related decisions

Q-RTG-7, Q-RTG-8 (the zone ceiling and the narrowing note).
