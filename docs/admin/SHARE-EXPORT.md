# Share an OPNsense or pfSense export: dmzctl migrate scrub

An OPNsense or pfSense backup (`config.xml`) holds passwords, keys, certificates, your domain, your host names, your users' e-mail addresses
and your public addresses. `dmzctl migrate scrub` (R-MIG-22) writes a copy without them that you can attach to a bug report or a migration
question, and that `dmzctl migrate opnsense` still reads the same way, so the problem you see is still in it.

## Run

Export the backup **without encryption** (OPNsense: System > Configuration > Backups; pfSense: Diagnostics > Backup & Restore). Then, on any
machine with `dmzctl` (package `dmzd-tools`; no root needed):

    dmzctl migrate scrub config.xml                         # writes config.scrubbed.xml
    dmzctl migrate scrub config.xml --keep-map map.tsv      # and what each pseudonym stands for: addresses, names (keep map.tsv, do not share it)
    dmzctl migrate scrub fw1.xml fw2.xml --keep-map map.tsv # an HA pair: both nodes with one key, so they still line up

It prints what it replaced:

    wrote config.scrubbed.xml: 36 secrets and 28 certificates redacted, 282 names, 54 e-mail addresses, 318 descriptions and 2 other details replaced; addresses mapped

## What changes

| In the export | In the copy |
|---|---|
| passwords, hashes, pre-shared keys, private and public keys, API keys, tokens, SNMP communities | `REDACTED` |
| certificates, private keys, CSRs, CRLs, any PEM block or long base64 blob | `REDACTED` |
| host names, domains, user names, domain-like words anywhere | `name-1`, `name-2`, ... (`fw1.example.org` becomes `name-1.name-2`) |
| e-mail addresses | `mail-1@example.invalid`, ... |
| descriptions and notes | `descr-1`, ... (an interface's description stays: it names the zone; `--keep-descriptions` keeps all) |
| SNMP contact and location, coordinates | `REDACTED` |
| IP addresses | mapped with a key made for this run and then forgotten (the files of one run share it: scrub a pair's exports together): networks stay networks, a public address keeps its last octet, a private one its last two, so gateways and DHCP pools still fit |
| MAC addresses | mapped; the vendor prefix stays unless `--strict` |

Every element stays where it was. Public service names (`pool.ntp.org`, `opnsense.org`, `netgate.com`) and the export's own keywords stay.

Before it writes, it checks that none of the values it replaced is left anywhere in the copy. If one is, it writes nothing and names the
element (never the value): that is a defect, report it with the message.

## Before you share it

Read the copy. A field the scrub does not know (a custom option, a script, a widget setting) keeps its words; only the names, addresses and
secrets the scrub found elsewhere are replaced in it. Two runs give different pseudonyms and addresses, so send one copy and keep its map.
