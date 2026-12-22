# report-166: The OPNsense migrator drops a routable loopback without a word and loses outbound NAT rows dmzd could carry

**Status:** fixed in 2.5.16
**Found:** 2026-12-20, the owner's scrubbed export of a field HA pair's secondary (kept outside the repository), while working on the migration (Q-HA-60)
**Issue:** -
**Area:** OPNsense migrator (`internal/migrate/opnsense`: `convert.go` `isLAN`, `firewall.go` `snatRules`); validator (`internal/validate/cross.go`, the SNAT pin check)
**Requirements:** R-MIG-5, R-MIG-6, R-NAT-3, R-NAT-7
**Severity:** medium: the migrated file silently loses an address the box's BGP sessions use, and outbound NAT for routed networks; one static-port rule becomes static for all of a host's traffic

## What happens

The export has a loopback `lo1` (interface `opt1`) with a routable `/32`, used as the BGP update source of both neighbours, a static WAN with
nine CARP addresses, routed networks behind a LAN router, and outbound NAT for them.

1. **The loopback.** `isLAN` skips every `lo*` device without a report line (meant for `lo0`, 127.0.0.1). R-MIG-5 says loopbacks are reported;
   `lo1` with its `/32` was in neither the file nor the report, only indirectly in the BGP rows ("update source `opt1` is not a LAN zone").
2. **Routed SNAT sources.** `snatRules` accepts a source only inside a LAN zone network. The validator accepts a source behind a zone's
   router too (R-NAT-7, Q-FW-13), and the routes were migrated, so six outbound NAT rows that dmzd carries were "not migrated".
3. **`sourceport`.** OPNsense's outbound NAT keeps a static rule's source ports in `<sourceport>` (the migrator's own branch for rules without a
   target reads it), but `snatRules` read only `<source><port>`. A rule "static ports for this host's port 7000" became "static ports for all of
   this host's traffic".
4. **Two matches counted as one pin.** With 3 fixed, the host's static-port entry and its plain entry (the rest of its traffic, the next rule)
   share `from` and `wan_ip`; the validator's pin check keyed on `from` and `to` only and refused the second as "already pinned".

## Expected

1. A loopback other than `lo0` with a non-loopback address is carried (Q-NET-12: a dummy interface) and reported.
2. A SNAT source inside a migrated route is migrated, like one inside a LAN zone.
3. The static rule's ports come from `<sourceport>` when `<source><port>` is empty.
4. An entry with `ports` and one without, for the same host, are two matches (the render puts them in file order, R-NAT-3).

## Reproduction

`dmzctl migrate opnsense --in <the export>`: no `lo1` row; "the source 10.x.0.0/16 is not inside a LAN network" for routed sources; with
those fixed, `firewall.snat[2].from: ... is already pinned`.

## Fix and test

`isLAN` writes such a loopback as a dummy `interfaces` entry and a BGP update source naming it as the neighbour's `source` (Q-NET-12, decided the same day); `snatRules` also accepts `c.routeNets` and reads
`<sourceport>`; the pin key includes `ports`. Test: TestConvert_Report166_RoutedSNATSourcePortAndLoopback (testdata/nat-routes.xml gains a
`lo0`, a `lo1`, a routed source and a host with both rules; it fails on the old code). The field export now converts with only the MAC
placeholders left as errors.

## Related decisions

Q-NET-12 (a loopback address and a BGP source address: not in dmzd today), Q-HA-60.
