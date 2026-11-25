# report-64: `dmzctl ha status` says `failover ready` and `guard ready` on a shared-WAN master whose WAN lease expired

- **Status:** open
- **Found:** 2026-11-25, owner, on rig-sa (sa-a, 1.40.99): the upstream DHCP server stopped (the rig's fake ISP, removed by a suite's
  cleanup); the lease expired 10 minutes after the last pivot and wan0 had no IPv4 address for 7 hours, while `ha status` said
  `failover ready`, `guard ready`, `ready yes, for 25347 s`. Only the lease line said `(EXPIRED)`.
- **Area:** HA status (shared WAN)
- **Requirements:** R-SW-36, R-CLI (ha status)
- **Severity:** medium: the box behaved correctly (dhcpcd kept soliciting, keepalived's `dmz_wan_check` failed), but the summary an admin
  or an AI reads first says all is well

## Expected

A master whose shared WAN has no address, or whose lease expired, says so in the summary lines (`ready no: the WAN has no address`, or a
`wan` line that is not `ok`), and the self-test reports it.

## Fix

Not yet: the status text is in the change path frozen until M3 only for new commands; a corrected summary is a bug fix and can be done with
a test that renders the status of a master with an expired lease. The self-test check (`wan.lease`) is a frozen request (NEXT-RELEASE).

## Rig note (not this bug)

How rig-sa got there: phase M's cleanup rolls sa-a and sa-b back and removes sa-isp's fake ISP (each rig-sa phase sets up and removes its own
fixtures; the tests require it). The rollback left sa-a running the shared WAN with its default route through wan0 and sa-b with its stack
stopped, so once the ISP was gone sa-a's runner lost its way to Forgejo and the next rig-sa run (820) could not get its jobs. Restored by hand
with `ispfix.py setup --profile sa ...` on sa-isp. A harness fix (the rollback state of a phase M DUT on rig-sa, or a management route that does
not depend on the WAN) is still open.

## Related decisions

Q-NET-6.
