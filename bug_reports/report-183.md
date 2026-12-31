# report-183: keepalived hangs or crashes when the directory of the persistent-hold track file is missing, and the HA apply fails

**Status:** fixed in 2.5.37 (schema-3 branch; bed proof: V10 without the tmpfiles workaround pending)
**Found:** 2026-12-30, local KVM bed scenario V10 (the VIP pair), on the `schema-3` branch; reproduced twice, both nodes.
**Issue:** -
**Area:** HA apply (keepalived), the persistent hold (`track_file dmz_held`)
**Requirements:** R-HA-59, R-HA-58
**Severity:** medium: HA does not start on a node whose `/var/lib/dmz/ha` is missing. Every package since 2.5.15 creates the directory
(dmzd.tmpfiles), so a packaged install is not affected; a box where the directory was removed, a restore that does not carry it, or a node
upgraded without tmpfiles having run would be.

## What happens

The rendered keepalived.conf has `track_file dmz_held { file "/var/lib/dmz/ha/hold" ... init_file 0 }` beside `vrrp_no_swap` and
`checker_no_swap`. With `/var/lib/dmz/ha` missing, keepalived 2.4.3 (Arch) hangs in `keepalived -t` (killed after 25 s and after 600 s) and
the service start dumps core (SIGSEGV). The apply's keepalived validation fails, the restart handler fails, and the takeover rolls back.

On the same guest the same file passes `keepalived -t` when either the `dmz_held` track file or the two `*_no_swap` lines are removed; a
minimal config passes. With the directory present (the bed fix, bb9e9c4a) V10 passes 13 of 13.

## Expected

R-HA-59: the hold file lives on disk and survives a reboot; its absence means "not held". HA must start whether or not the directory exists.

## Reproduction

On a node of the VIP pair: `rm -rf /var/lib/dmz/ha`, then `keepalived -t -f /etc/keepalived/keepalived.conf` (hangs) or an apply (the
keepalived handler fails).

## Where in the code

`internal/paths/paths.go` (`HAHeldFile`); the keepalived renderer's `track_file dmz_held`; the apply's keepalived step, which writes the config
and restarts keepalived without making sure the track file's directory exists.

## Fix and test

The apply creates `/var/lib/dmz/ha` (0700) before it validates or restarts keepalived, wherever HA is on; the doctor reports it missing. Test:
the HA apply on a filesystem without the directory creates it before the keepalived step. Upstream: a keepalived crash on a missing track-file
directory is worth reporting to keepalived.

## Related decisions

Q-HA-60 (the persistent hold).
