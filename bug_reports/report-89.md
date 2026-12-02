# report-89: a feature whose packages are not installed cannot be applied through the daemon (the plan, a check run, fails on the absent unit)

- **Status:** open
- **Found:** 2026-12-02, the local KVM bed, Fedora 45 guest (tests/rig/fed_stage.py phase `stage2`); the text is not Fedora specific
- **Area:** apply (check mode, services)
- **Requirements:** R-APPLY-49 (`--check` shows what would change and changes nothing), R-APPLY-50
- **Severity:** medium on a bare box: `dmzctl apply` through the daemon (the normal path, R-APPLY-49) fails for every feature that needs a package the box does not have, although the engine would install it

## What happens

On a box where `kea`, `dnsdist` or `bird` are not installed yet, `dmzctl apply --check` with that feature turned on prints the whole diff and then
`runuser: user dnsdist does not exist ...` and `dmzctl: a service did not start: kea-dhcp4.service: Could not find the requested service kea-dhcp4.service`, and exits 1.
The in-process engine installs the packages first and applies cleanly (FEDORA-PLAN 9.8); through the daemon (`dmzctl apply --window 4`) the same document fails with the same two lines, rc 1, and
no package is installed: the daemon's plan is a check run, which stops on the absent unit before the apply starts (the journal shows `rpm -q` and `systemctl is-enabled kea-dhcp4.service`, no `dnf`).

## Expected

In check mode a service that the plan would install is reported as "would install and start", not probed; exit 0 when the plan could be made.

## Reproduction

A box with dmzd applied and no Kea: add `lan.dhcp` to `gateway.yml`, `dmzctl apply --check; echo $?`.

## Where in the code

The service convergence and diagnostics of `Engine.Run` in check mode (internal/apply/engine.go, the `units` loop near line 240, and `diagnose`, handlers.go).

## Fix and test

Open: a test with the recording runner where the unit is unknown in check mode and the exit is 0 (TestCheck_RAPPLY49_UninstalledServiceIsNotAFailure).

## Related decisions

none.
