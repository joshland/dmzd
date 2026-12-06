# report-103: an apply that cannot reach a running daemon falls back to the in-process engine, without a rollback window

- **Status:** fixed in 2.1.24 (cause of the one sighting unconfirmed: no journal lines of fed-1a reached Loki for that minute)
- **Found:** 2026-12-05, rig-fed run 1285 (stage1 on 2.1.23): `dmzctl apply --window 5` printed the change and `changed=1` but no
  "applied through the daemon" line, so no pending apply and no rollback timer. The next stage1 run (1287) went through the daemon.
- **Area:** `dmzctl apply` and every edit that applies (internal/cli: viaDaemon, dialDaemon)
- **Requirements:** R-APPLY-49 ("with the daemon running ... send the document to it and wait for `dmzctl confirm`")
- **Severity:** high when it happens: a change on a box with the daemon is applied with no rollback, and nothing says so

## What happens

`viaDaemon` dialled the daemon's socket once with a one-second timeout; on any failure it returned nil and the caller ran the in-process engine. A daemon
that was starting, busy, or briefly not accepting (the stage1 apply came seconds after `systemctl start dmzd`) therefore gave an unprotected apply.

## Expected

With the daemon's socket on the box, an apply goes through the daemon or does not happen.

## Fix and test

`viaDaemon`: no socket file, in-process as before (a box without the daemon). A socket file: dial again for up to 5 s (`daemonDialWait`), then refuse with
the socket, the reason (no rollback window in-process) and the remedy (`systemctl restart dmzd`; remove a stale socket on a box without the daemon). The
daemon removes its socket on a normal stop (the listener unlinks on close), so a stale socket means a crash or a kill. Test:
TestApply_RAPPLY49_ASilentSocketIsARefusalNotAnInProcessApply.
