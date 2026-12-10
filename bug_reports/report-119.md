# report-119: the 6in4 broker update job fails at every boot while its password is left for later

**Status:** fixed in 2.1.68 (rig proof pending: the next rig-sa Z or K run, doctor without AL-BOOT-4)
**Found:** 2026-12-10, rig-sa runs 1423 (K6.doctor) and 1468 (M.doctor.sa-a): `boot: dmz-he-update.service failed during startup`
**Area:** ipv6 (6in4 tunnel), alerts
**Requirements:** R-HE-5, R-APPLY-63, R-ALERT-9 (AL-BOOT-4)
**Severity:** medium: a critical boot alert and a doctor defect (exit 2) on a box that is working as configured

## What happens

rig-sa's document has `wan.ipv6.tunnel.update` but no `/etc/dmz/he/update.secret`. The apply warns about the missing secret, as R-APPLY-63
says (a warning; the admin can set it later). The update timer is enabled anyway; its job runs one minute after the boot, fails without the
password, and the boot check raises AL-BOOT-4 (critical) for the failed unit; `dmzctl doctor` then exits 2.

## Expected

A secret left for later is a warning and nothing worse: the job that needs it does not run until it exists.

## Fix and test

`ConditionPathExists=<password_file>` in the unit's `[Unit]` section: systemd skips the job (a skipped unit is not a failed one). Golden:
2 files (`dmz-he-update.service` of gateway-6in4 and gateway-ha-6in4), DEVIATIONS row. Test TestHE_RHE5_Report119_UpdateSkippedWithoutItsSecret.

## Related decisions

Q-V6-2.
