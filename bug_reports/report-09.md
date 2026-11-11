# report-09: an apply that creates the dnsdist console key fails on `reload dnsdist` when dnsdist is already running

- **Status:** fixed in 1.34.2 (rig proof: run 222, the apply of block `apply` passes on hostc and hosta)
- **Found:** 2026-11-11, rig run 220, block `apply`, on hostc and hosta, after block `pending-clear` had let a daemon roll back an old pending apply.
- **Area:** apply, dns
- **Requirements:** R-APPLY-36 (the console key), R-APPLY-30 (the reload handler)
- **Severity:** medium. The apply fails (rc 1) and the node is left half applied; a second apply succeeds.

## What happens

The rollback of the old pending apply restored the node to an earlier state in which `dnsdist` was running and `/etc/dmz/dns-console.key` did not exist. `dnsdist.conf`
(R-DNS-1) opens `controlSocket("127.0.0.1:5199")` only when that file exists as dnsdist starts, so that process has no console. The next apply created the key (R-APPLY-36),
found `dnsdist.conf` unchanged (no restart notified), and ran the `reload dnsdist` handler: `handler "reload dnsdist" failed: connecting socket to 127.0.0.1:5199: Connection refused`.
Node journal (Loki): `dnsdist` pid 17886 listening on :53 at the time of the apply, `dnsdist.service: Deactivated` at the next stop.

## Expected

An apply that creates the console key leaves dnsdist with a console, so the data it was just given is read.

## Reproduction

`TestConsoleKeyRestartsDnsdist_RAPPLY36`: the key is absent, dnsdist is "running", the console refuses; the apply failed with the message above before the fix.

## Where in the code

`internal/apply/component.go` `consoleKey`: it created the key and notified nothing.

## Fix and test

`consoleKey` notifies `restart dnsdist` when it creates the key; `flush` drops a pending `reload dnsdist` when a restart is pending in the same flush (the restart has read the data and its console is
not open the moment it returns). The same test checks that an existing key restarts nothing.

## Related decisions

None. R-APPLY-30 ("no restart fallback") stands: the reload still never restarts; the restart here is notified by the key, not by a failed reload.
