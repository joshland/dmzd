# report-178: conntrackd failed at boot before the HA link had its address, and was never restarted

**Status:** fixed in 2.5.27 (TestHA_RHA35_Report178_ConntrackdRetriesUntilTheLinkAddress)
**Found:** 2026-12-22, `dmzctl doctor` after a reboot of a field node that took over an OPNsense secondary (held, plain HA link)
**Issue:** -
**Area:** render (`internal/render/overlayunits.go`, the conntrackd drop-in)
**Requirements:** R-HA-35
**Severity:** medium: no state sync until someone restarts conntrackd; a failover in that time drops the flows

## What happens

```
conntrackd[453]: [ERROR] can't open channel socket: Cannot assign requested address
conntrackd[453]: [ERROR] initialization failed
systemd[1]: conntrackd.service: Failed with result 'exit-code'.
```

conntrackd binds its sync channel to the HA link's address. At boot it started before networkd had set that address, failed, and
nothing restarted it. The overlay shape already had `Restart=on-failure` for the same reason (report-14); the plain link had no ordering
and no restart.

## Fix

Every HA node's drop-in orders conntrackd after systemd-networkd and restarts it every 5 s on failure, with no start limit.

Field workaround before 2.5.27: `systemctl restart conntrackd` once the link is up.
