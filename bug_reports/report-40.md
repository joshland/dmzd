# report-40: the takeover leaves systemd-resolved running and finds a foreign owner of port 53 only at the apply, after NetworkManager is off

- **Status:** fixed in 1.40.70 (rig proof pending)
- **Found:** 2026-11-21, owner, following docs/install/INSTALL.md on Arch (`dmzctl setup`, `dmzctl host check`, `dmzctl validate`, `dmzctl host takeover`)
- **Area:** internal/ctl/host (check, takeover, confirm, rollback), internal/ctl/doctor
- **Requirements:** R-CLI-52 (amended), R-CLI-67, R-CLI-68 (new); Q-CLI-16

## What the owner said
"on arch it left systemd-resolv operating ... The default config seems to have this enabled on arch. We know that port :53 being bound will cause a hard stop which prevents take over, that should either be dealt with directly by the script or create an errors in validate. If the current process is already dnsdist, we don't care. If it's not, and we're using dns, then we care very much."

Then, deciding Q-CLI-16: "Takeover should be a commanding process that ruthlessly suppresses non-dmzd services to the best of it's ability."

## What the code shows
- `host check` (internal/ctl/host/host.go, `Rows`) reported only `info port 53 in use (...)`; the takeover preflight (`runTakeover`) refuses only on `FIX` rows other than NetworkManager, and R-CLI-52 listed "port 53 in use" as ignored.
- A foreign owner of port 53 was therefore found at the apply, after NetworkManager was already off, when dnsdist could not bind; the takeover rolled back.
- The apply frees only the systemd-resolved stub (127.0.0.53/54, R-APPLY-39, internal/apply/component.go `freePort53`) and stops resolved at the end only when the resolver list is non-empty and, with dns on, dnsdist is active at that moment (R-APPLY-40, internal/apply/secrets.go `finalize`). A stock Arch box has resolved active and enabled with the stub on port 53.

## Not reproduced
The exact reason resolved stayed running on the owner's box is not proven. The code allows it when dnsdist is not active at the last step of the apply, or when the resolver list is empty (an empty list leaves resolved and resolv.conf alone). No run on a real Arch box has been made.

## Expected
With dns on, a foreign owner of port 53 never reaches the apply: the takeover deals with it before the apply, says what it did, can undo it until confirmed, and confirms only a box where dnsdist holds the port.

## Fix
- R-CLI-67: `host check` classifies the listeners on port 53 (dnsdist or nothing: ok; the resolved stub: ok, the apply frees it; another owner: warn, "the takeover will stop it"; a protected owner: FIX); after the apply the takeover verifies that dnsdist holds port 53 (5 looks), else it rolls back (F2); `host takeover` notes a still-running systemd-resolved; `dmzctl doctor` warns about the stub symlink. Not added to `dmzctl validate`: it is a pure configuration check (workstations, CI, `--host`) and cannot see the box.
- R-CLI-68 (Q-CLI-16): the takeover suppresses what competes (one table, a protected list, `--keep`, a manifest, restored by the rollback, masked by confirm).
- Tests: see the two requirements in docs/spec/cli.md.

## Related decisions
Q-CLI-16.
