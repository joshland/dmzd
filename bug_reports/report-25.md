# report-25: the flap-storm damper verdict reads the guard after a guard restart and sees an empty damper

- **Status:** fixed in 1.40.46 (rig proof pending: phase S flapstorm)
- **Found:** 2026-11-20, rig run 646 (torture, rig-1), job s-hosta: `S.flapstorm.damped.hosta` FAIL, "HA link damper after 6 flap rounds: penalty 0.0, flaps 0, damped True, alarms []".
- **Area:** rig harness (tests/rig/suite_s.py, tests/rig/torture.py)
- **Requirements:** R-HA-25
- **Severity:** low: the product damper worked; the test gave a false failure.

## What happens

The guard journal shows `alarm AL-HA-25 raised: ha_link is flapping (penalty 2506, 3 drops)` at 23:55:33 and `cleared` at 23:56:09. The storm cycle (flap, keepalived, guard, bounce) then restarted the guard at 23:56:38, 21 s before the verdict read at about 23:56:59. The damper lives in guard memory, so the fresh guard reported penalty 0, flaps 0 and no alarm.

## Expected

The verdict uses what the damper showed during the storm, not only the state after the last action.

## Where in the code

`do_flapstorm` in `tests/rig/suite_s.py`; `torture.damper_seen`; the damper itself is `internal/ha/damping.go` (unchanged).

## Fix and test

`do_flapstorm` reads the guard's damping document right after each flap round, and the verdict is `torture.damper_seen` over all readings plus the final one. Test: `Storm.test_last_action_can_be_a_guard_restart_RHA25` in `tests/test_rig_torture.py`.

## Related decisions

None.
