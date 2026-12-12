# report-86: a failed takeover's rollback "verifies" a box whose DHCP WAN under networkd is gone

- **Status:** fixed in 2.1.82 (TestRollbackNow_RCLI52_Report86_DHCPLinkMustComeBack, TestCheck_RCLI52_Report86_WarnsAboutAForeignDmzFile)
- **Found:** 2026-12-01, the Fedora 45 rehearsal on the local bed (docs/dev/FEDORA-PLAN.md section 9.2)
- **Area:** host takeover rollback (internal/ctl/host)
- **Requirements:** R-CLI-52 (F2, the verified rollback)
- **Severity:** low (needs a hand-written file named `*-dmz-*`), but the message is wrong

## What happens

A box already ran systemd-networkd with a hand-written DHCP WAN file named `/etc/systemd/network/10-dmz-wan.network`. A takeover that failed ran the rollback script, which
removes every `/etc/systemd/network/*-dmz-*.{network,netdev,link}` (`rollbackScript`, internal/ctl/host/host.go). The box was left with its NIC unmanaged and no address, and the
output still said "verified: the default route and 0 static address(es) of the previous network are in place".

## Expected

The rollback's verification (R-CLI-52 F2) must not report success when the box has no address on the NIC that carried the management path before the takeover. A DHCP-addressed
link under networkd has no static address, so the snapshot saw "0 static address(es)" and the check was satisfied by nothing.

## Reproduction

On a networkd box with a DHCP WAN file named `10-dmz-wan.network`, run `dmzctl host takeover` so that it fails before the confirm; read the rollback output and `ip -4 a`.

## Where in the code

`rollbackScript` (host.go:306-318) deletes by glob; `finishRollback` and `readSnapshot` (host.go:471-539) compare static addresses and the default route only.

## Fix and test

Done (2.1.82). The snapshot records every physical NIC that had a dynamic IPv4 address (`dynamic`), the verification requires an IPv4 address on each again,
waiting up to 30 s (15 checks, 2 s apart) for its DHCP client, and the "verified" line names the DHCP links; a NIC still without one is the loud block and a failed
rollback. `host check` warns about every `*-dmz-*` `.network`, `.netdev` or `.link` file whose first line is not dmzd's banner. Was: Two parts: the snapshot should record the DHCP-managed state of the management link (networkctl `configured`/`routable`) and the verification should require it again; and
`host check` should warn about a user file matching `*-dmz-*` that dmzd did not write. A test per part (TestTakeover_RCLI52_...).

## Related decisions

Q-FED-4 (the takeover installs networkd on Fedora); the workaround is the name `10-fedora-wan.network` in tools/fedora-networkd-takeover.sh.
