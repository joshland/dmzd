# report-157: `ci_run.py wait` finishes a run early when other runs overlap it

**Status:** open
**Found:** 2026-12-17, the 2.5.9 rig regression (runs 1846 and 1847)
**Area:** rig tooling (`tests/rig/ci_run.py`)
**Requirements:** none (test tooling)
**Severity:** medium for the campaign: a step is scored on no tests and the next dispatch is refused as "rig busy"; dmzd is not affected

## What happens

`job_states` reads `/actions/tasks?limit=100`, the newest 100 jobs of the repository. When a rig run (150 jobs) overlaps another rig run and a release
build, part of its jobs fall out of that window; the wait sees only finished ones and returns about a minute after the dispatch. The campaign then scores
the step as 0 PASS and the next dispatch on the same rig is refused, because the run is still going.

## Expected

The wait ends when the run has ended.

## Fix and test

Not yet made. Read the run's own status (`/actions/runs`, by its number) or page the tasks list until every job of the run is seen. The 2.5.9 campaign
waited on the run status instead (a local wrapper) and re-ran the steps that had been scored early.
