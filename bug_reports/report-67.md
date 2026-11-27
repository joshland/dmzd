# report-67: `ddns` refuses wildcard names, and a script stopped halfway cannot be run again

- **Status:** fixed in 2.0.14
- **Found:** 2026-11-26, field unit, `tools/opnsense-ddns.py` run on the OPNsense export
- **Area:** DNS (dynamic DNS)
- **Requirements:** R-DNS-25 (the `name` key), R-DNS-26, R-DNS-28 (the zone lookup), R-DNS-29 (`ddns add`)
- **Severity:** medium (the field unit's migration of its DynDNS entries stopped)

## What happens

1. An OPNsense DynDNS entry for a wildcard record (`*.lab.example.com`) becomes `dmzctl ddns add '*.lab.example.com' ...`, which the validator refuses:
   `ddns[4].name: "*.lab.example.com" is not a fully qualified host name (...; no wildcard)`. Route53 and Cloudflare both keep wildcard A records.
2. The script runs with `set -e`, so it stops there. The names before it were already added (`--no-apply`), and running the script again after a fix
   fails on the first of them: `... is already in the ddns list`.

## Expected

A wildcard record (`*` as the whole first label, then at least two labels) is a valid `name`; its zone is looked up from the parent name. Adding an entry
that is already listed with exactly the same settings changes nothing and succeeds, so a script can be run again.

## Reproduction

    dmzctl ddns add '*.lab.example.com' --provider route53 --no-apply      # refused
    dmzctl ddns add a.example.com --provider route53 --no-apply; dmzctl ddns add a.example.com --provider route53 --no-apply   # second refused

## Where in the code

`internal/validate/ddns.go` `ValidDNSName`; `internal/ddns/route53.go` and `cloudflare.go` `FindZone`; `internal/ctl/ddns/edit.go` `runAdd`.

## Fix and test

`ValidDNSName` accepts a leading `*.` before at least two labels (`*.com`, `a.*.example.com` and `a*.example.com` stay refused); both clients drop the
`*` label before the zone lookup; `ddns add` of an identical entry is "no change" (exit 0), with other settings it is still refused. Tests:
TestCheckDDNS_RDNS25 (wildcard cases), TestRoute53_Report67_WildcardFindsTheParentZone, TestEdit_RDNS29_AddAndRemove (same entry again, wildcard).

## Related decisions

Q-DNS-11.
