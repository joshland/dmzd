# INV-2: `dmz-ddns-update` and `dmz-he-update` fail once at boot

- **Status:** watching
- **First seen:** 2026-11-29, both nodes of the field pair
- **Promote to:** a bug report if the first run's journal shows the exit "no WAN address" on a node that settles normally (the unit should then
  skip, not fail)

## Sightings

| Date | Node | dmzd | What was seen |
|---|---|---|---|
| 2026-11-29 | primary of the field pair, the boot of INV-1 | 2.0.32 | both units failed at boot, beside the 120 s wait-online |
| 2026-11-29 | secondary of the field pair (BACKUP) | 2.0.32 | both units failed at boot; later ddns runs exit 0 ("not the HA master (state BACKUP)") |
| 2026-12-10 | rig-sa (sa-a), not the field | 2.1.67 | `dmz-he-update` failed at every boot: its password file was never set. A different cause, fixed by report-119 (the job is skipped without its secret); the field pair has its secrets, so its failure is still this investigation's |

## Leading guess

The units ran before the node had a WAN address, or before keepalived settled on BACKUP: they only order `After=network-online.target`, and the
commands exit 1 with no WAN address (`internal/ctl/ddns/ddns.go`, `internal/ctl/ipv6/ipv6.go`). On the primary this follows from INV-1.

## Evidence wanted

The first lines of `journalctl -b -u dmz-ddns-update -u dmz-he-update -o short-monotonic` from a boot of each node, with
`journalctl -b -u keepalived -o short-monotonic | head -20` from the same boot to see the state at that moment.
