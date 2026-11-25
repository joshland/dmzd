# report-60: a migrated BGP node stops announcing the default route the *Sense box announced through kernel redistribution

- **Status:** fixed in 1.40.99 (the migrator); found by the owner on the first field unit's export
- **Found:** 2026-11-25, owner: "when we're running routing as a firewall, we need to advertise ourselves as the default route over BGP". The
  field export (kept out of the repository) has three enabled neighbors, `defaultoriginate` 0 on each, and the redistributions `connected` and
  `kernel` into BGP; `migrate opnsense` wrote the neighbors without `default_originate` and only warned "redistribution of `kernel` into BGP: not
  migrated".
- **Area:** migration (OPNsense BGP), parallel defaults
- **Requirements:** R-RTG-9, R-RTG-7, R-MIG-16
- **Severity:** high at the cutover: the box's BGP peers lose their default route through the firewall

## What happens

FRR's `redistribute kernel` announces the kernel's routes, the default route to the WAN gateway among them, to every neighbor whose outbound
route map does not filter it. The peers took their default route from the firewall that way, with `default-originate` off. dmzd's `redistribute`
has only `connected` and `static` (BIRD's kernel protocol is not exported into BGP), so nothing announced 0.0.0.0/0 after the migration.

## Expected

The migrated node announces the default route to the same neighbors the box did (R-RTG-7 `default_originate`), and a node beside the box in
service does not (it would compete with the box for the peers' default traffic).

## Fix

- `internal/migrate/opnsense/bgp.go`: with an enabled kernel redistribution without a route map, a neighbor without an outbound route map gets
  `default_originate: true` and a review row (dmzd announces it always, FRR only while the box had a default route); a neighbor with an outbound
  route map, or a kernel redistribution with one, gets a review row that says to set it by hand. The warning about the kernel redistribution now
  says only its other routes are not migrated. Test: TestMigrate_RRTG9_Report60_KernelRedistributionCarriesTheDefault.
- `internal/migrate/parallel/defaults.go`: `gateway-parallel.yml` leaves `default_originate` out of every neighbor, with a note to set it again at
  the cutover. Test: TestDefaults_RMIG16 (bgp.xml row).

Not changed: whether a node with `routing.bgp` should announce the default without being told (a product default) is the owner's call.

## Related decisions

Q-RTG-1, Q-MIG-5.
