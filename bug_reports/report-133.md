# report-133: with logging.ship.loki.buffer_mb 256 Vector refuses to start and every apply fails

**Status:** fixed in 2.1.85 (TestVector_RLOG16_BufferPolicy, TestVector_RLOG16_AStartFailureInTheServicesStepIsOnlyAWarning)
**Found:** 2026-12-12, rig-1 run 1627 (2.1.83), phase A on hosta (Loki: vector's own log)
**Area:** internal/render (vector), internal/apply (services)
**Requirements:** R-LOG-16
**Severity:** high where the disk buffer is used: no apply succeeds; the rigs use it

## What happens

1. `buffer_mb: 256` (the smallest allowed, "Vector's minimum" in R-LOG-16) rendered `max_size = 268435456`. The Vector on the rig refuses it:
   `parameter 'max_buffer_size' was invalid: must be greater than or equal to 268435488 bytes` (256 MiB of data plus a 32-byte header), and
   systemd stops restarting it after five tries.
2. R-LOG-16 says a Vector that does not start is a warning, never the apply's failure. The restart handler honoured that, but the services
   step then ran `systemctl start vector.service`, which failed on the start limit, and that failure failed the apply. Every later apply on
   hosta returned rc 1 (phase A: about thirty checks).

## Fix

- The disk buffer is at least 268435488 bytes: `buffer_mb: 256` renders that.
- A failed start of vector.service in the services step is the same warning as in the handler.
