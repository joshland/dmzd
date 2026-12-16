# report-139: the keepalived starvation test's case B fails intermittently in a full `make check`

**Status:** open
**Found:** 2026-12-15, two full `make check` runs on a development host (4 CPUs, kernel 7.3) on branch `ui-dev`: `tests/test_keepalived6_bed.py::Keepalived6Bed::test_starve` failed in case B both times, and passed run alone right after
**Area:** tests (`tests/keepalived6/starve.sh`, the ELECTOR-TORTURE layer 4 baseline)
**Requirements:** none of dmzd's: the test measures keepalived, not dmzd
**Severity:** low: dmzd's output is not involved; the cost is a `make check` that fails on a correct tree and has to be repeated

## What happens

Case B puts fa's keepalived (MASTER) at CPU weight 1 against `nproc * 2` busy loops at weight 10000 for 20 s and expects nothing to move. In the two failing runs fb also held the VIP for 7642 ms and 2435 ms (`dual`), one takeover each (`fb 1`). The other cases (A, the 0.1 % cap; C, the 2, 5 and 10 s freezes) passed in both runs. Run alone, case B passed (95 s), and it passed inside an earlier full `make check` the same day.

The first failing run overlapped a `go test` of two packages; the second had nothing else running beside it, so outside load is not the whole explanation: the baseline itself, a weight-1 task advertising every second under 10000-weight loops, is not reliable on this host.

## Expected

The test passes or fails on the same tree in every run.

## Reproduction

`make check` on a 4-CPU host; or `python3 -m pytest -q tests/test_keepalived6_bed.py -k test_starve` repeated while another CPU-bound job runs.

## Where in the code

`tests/keepalived6/starve.sh` lines 110 to 116 (case B).

## Fix and test

Not decided. Either case B records its numbers as INFO (it is a measurement of keepalived under starvation, which ELECTOR-TORTURE layer 4 uses as a baseline) rather than a pass/fail check, or it is retried once and fails only when both attempts move the VIP.

## Related decisions

Q-HA-53 (the same bed's journal test).
