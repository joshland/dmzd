# report-143: the apply replaces `/etc/hosts` and loses the entries an admin wrote

**Status:** fixed in 2.5.1 (rig proof pending)
**Found:** 2026-12-16, run 1770 (rig-sa, phase W, 2.5.0): both nodes lost the CI server after their first apply
**Area:** apply, render (hostname)
**Requirements:** R-CFG-64
**Severity:** high: an update to 2.5.0 removes every hand-written entry from `/etc/hosts` at the first apply, and whatever depended on one stops working

## What happens

2.5.0 (Q-CFG-16) renders the whole of `/etc/hosts`: localhost and the box's name. Any other line of the present file is gone. On rig-sa-a and rig-sa-b the runners then resolved the CI server's
name to a public address that is not the server, and restarted without end. The suites' rollback restored networkd's files and resolv.conf, not `/etc/hosts`, so the nodes stayed lost.

The old file was not seen: that it held an entry for the CI server is inferred from the address the runners used before and after the apply, and the owner confirmed that the nodes need one.

## Expected

dmzd writes its own lines and keeps the admin's (owner, 2026-12-16, in Q-CFG-16).

## Reproduction

TestHosts_RCFG64_KeepsTheAdminsEntries. On a box: add an entry to `/etc/hosts`, then apply.

## Where in the code

`internal/render/hostname.go` (`renderHostname`), `internal/apply/component.go` (`install`).

## Fix and test

The plan marks the file `keep_lines`; `install` puts dmzd's lines first and keeps the others (`internal/apply/hosts.go`). A file that cannot be read fails the apply. The AppArmor profile (complain
mode) lets the daemon write both files. The suites' rollback restores `/etc/hosts` and `/etc/hostname`. Tests: TestHosts_RCFG64_KeepsTheAdminsEntries, TestHosts_RCFG64_AnUnreadableFileIsNotReplaced.

Entries that 2.5.0 already removed do not come back: they must be written again.

## Related decisions

Q-CFG-16.
