# report-75: the OPNsense import drops the Route53 zone id of the DynDNS plugin's accounts, so the update needs a permission the key lacks

- **Status:** fixed in 2.0.31 (the hand fix below proven in the field 2026-11-29: with `zone` set, all five names were sent and later runs were `unchanged`; the import fix itself is proven by its test)
- **Found:** 2026-11-29, field (the first field unit after its OPNsense cutover, 2.0.29)
- **Area:** migrate (OPNsense), DNS (dynamic DNS, Route53)
- **Requirements:** R-MIG-20 (dynamic DNS rows), R-DNS-26 (the Route53 client)
- **Severity:** medium. No dynamic DNS name was updated after the cutover: every run of `dmz-ddns-update.service` failed with HTTP 403.

## What happens

Every Route53 name fails, on each 5 minute run:

    <name>: not updated to <WAN address>: Route53 answered HTTP 403 AccessDenied: User: <IAM user> is not authorized to perform:
    route53:ListHostedZonesByName because no identity-based policy allows ...

The IAM keys are scoped to their hosted zones and may only change records (`route53:ChangeResourceRecordSets`), as OPNsense needed. The `ddns:`
entries have no `zone`, so dmzd looks the zone up by name (R-DNS-26), and the keys may not list zones.

## Why the entries have no zone

The export keeps its Route53 names in the DynDNS plugin's accounts (`OPNsense/DynDNS/accounts/account`, service `aws`), and each account holds its
hosted zone id in `<zone>` and its TTL in `<ttl>`. `migrate` read `zoneid` and `ttl` only from the legacy `dyndnses` list. For a plugin account it
passed an empty zone, so the `ddns:` entry it printed to paste had no `zone:`. The owner confirmed that the converted file has no zone id.

## Expected

The plugin account's zone id and TTL are carried into the printed entry, the same way the legacy list's are. A refused zone lookup says what to do.

## Where in the code

- `internal/migrate/opnsense/convert.go`, `dynDNSRows`: the plugin accounts' row was called with `""` for the zone and the TTL.
- `internal/ddns/route53.go`, `FindZone`: on a refusal it returned only Route53's message.

## Fix and test

- The plugin account's `zone` and `ttl` go through the same checks as the legacy list's (`validate.DDNSZoneOK`, `DDNSTTLOK`; a TTL of 300 is left
  out as the default). Test: `TestConvert_RMIG20_Report75_PluginAccountKeepsItsZone`.
- An `AccessDenied` answer to the lookup stops it, and the message adds `this key may not look the zone up: set the hosted zone id as `zone``, with the
  `dmzctl ddns` lines that do it. Test: `TestRoute53_Report75_AccessDeniedSaysSetTheZone`. docs/admin/DDNS.md's failure table says the same.

## On the field unit

A box converted before 2.0.31 keeps its entries without `zone`. Set it for each name: `dmzctl ddns remove <name>`, then
`dmzctl ddns add <name> --provider route53 --zone <id> --secret-file <its file>` (the id is the OPNsense account's zone, or Route53 > Hosted zones).
Alternatively, edit `gateway.yml` and apply.

## Related decisions

Q-DNS-11 (dynamic DNS), R-DNS-25.
