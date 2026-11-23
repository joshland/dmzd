# OPNsense migrator (Q-MIG-2)

`dmzctl migrate opnsense --in config.xml [--out DIR] [--mac DEV=MAC]... [--node a|b]` reads an OPNsense backup and writes `gateway.yml` (schema v2, Q-CFG-5) and
`migration-report.md`. Exit 0 when the file validates, 1 when it still needs edits. Code: `internal/migrate/opnsense`, `internal/ctl/migrate`.

`schema_version: 2` is the standard (Q-CFG-5): v2 is a superset of the formula's v1 and adds dmzd's own sections; v1 files are still read.

## Requirements

R-MIG-1 to R-MIG-10 are in [../spec/migrate.md](../../spec/migrate.md).

## Not migrated (listed in the report)

Other filter rules, IPv6 pinholes, bonds/bridges, WireGuard, OpenVPN, IPsec, BGP/OSPF, HAProxy, Nginx, IDS, and everything else under `OPNsense/`. WireGuard is the first candidate for a next step.

## Tests

Synthetic fixtures `internal/migrate/opnsense/testdata/pair.xml` and `nat-routes.xml` (routes, NAT, aliases); `TestConvert_RealExports` runs over `samples/` (never committed) when present.
