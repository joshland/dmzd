# report-69: `dmzctl takeover` marks a running takeover failed after one odd `systemctl is-active` answer

- **Status:** fixed in 2.0.17 (KVM bed proof: V2; rig proof pending: rig-1b-takeover)
- **Found:** 2026-11-27, local KVM bed, scenario V2 (two failures in three runs)
- **Area:** CLI (host takeover, the detached run)
- **Requirements:** R-CLI-54, R-CLI-71
- **Severity:** high (the admin is told the takeover failed while it goes on, renames the NICs and confirms itself; a script or the bootstrap acting on the exit status works against a box in another state than it thinks)

## What happens

The foreground `dmzctl takeover` starts the run as the transient unit `dmz-takeover-run` and polls the status file and `systemctl is-active` once a
second. The first poll on which `is-active` did not print `active` counted as "the unit ended without a result": the foreground wrote `failed` into the
status file and exited 1. The run itself was still going: it confirmed (or rolled back) later and wrote its own state over `failed`.

In V2 the test read `state='failed'` right after the command returned, with the NICs still `eth0`/`eth1` (the apply had not run yet) in one run and
already `wan0`/`lan0` in the other; the takeover log on the guest ended `Verified and confirmed` a minute later, once the test unmasked sshd.

An empty answer (the 10 s `ExecRaw` timeout of a `systemctl` that waits on the run's own `daemon-reload`s) or a transitional state (`activating`,
`reloading`) is enough.

## Expected

The foreground reports the run's own result. It treats the unit as ended only when systemd says so (`inactive`, `failed`), and reads the status file
again before writing `failed`.

## Reproduction

`python3 tests/vm/flow.py V2`, repeated; intermittent (failed 2 of 3 on 2026-11-27).

## Where in the code

`internal/ctl/host/detach.go`, the wait loop after `systemd-run`.

## Fix and test

The unit counts as ended only on two consecutive polls that print `inactive` or `failed` (`unitEnded`), and the status file is read again before the
foreground writes `failed`. `TestTakeover_RCLI54_TransientUnitStateIsNotAnEnd` (an empty answer, `activating`/`reloading`, one `inactive` between two
`active`) fails on the old loop and passes. `tests/vm/flow.py` V2 now prints the takeover's output when the state is wrong.

## Related decisions

Q-CLI-18 (takeover-first bring-up).
