# report-107: a rolled-back takeover leaves systemd-resolved without its stub (no DNS on the box)

- **Status:** fixed in 2.1.28
- **Found:** 2026-12-06, rig 1b run 1310 (rig-1b-takeover on 2.1.27), check `T2.rollback`
- **Area:** the rollback script of `dmzctl host takeover` (internal/ctl/host/before.go `restoreHost`, suppress.go `restoreSuppressed`)
- **Requirements:** R-CLI-52 (rollback script), R-APPLY-40, R-CLI-68
- **Severity:** high for a box that rolls back from a takeover with `dns` on: `/etc/resolv.conf` is put back as the link to resolved's stub, and the stub does not answer

## What happens

The rollback script puts the host settings back early (`restoreHost`, before the network manager returns). That includes starting systemd-resolved
again when it was active before the takeover. dmzd's dnsdist still holds port 53 at that moment: it is stopped only later, by `restoreSuppressed`.
resolved finds 127.0.0.53:53 taken, logs it and turns its stub off for good (until it is restarted). dnsdist stops two seconds later and nothing answers on
127.0.0.53, which is where the restored `/etc/resolv.conf` points.

Rig evidence (rig1b-hosta journal in Loki, run 1310, the T2 rollback):

    11:36:59 Another process is already listening on UDP socket 127.0.0.53:53.
    11:36:59 Turning off local DNS stub support.
    11:36:59 Stopping DNS Loadbalancer...

The check then found systemd-resolved active and enabled but holding nothing on port 53 (`holders=[]`). The name of the CI server still resolved, from
`/etc/hosts`.

## Expected

After a rollback, resolved runs as before, with its stub on 127.0.0.53:53.

## Fix and test

`restoreHost` stops dnsdist.service just before it starts systemd-resolved (only when resolved was active before). TestRollbackScript_RCLI52_KernelSettingsAndBootFilesComeBack
runs the script with shims and checks that `systemctl stop dnsdist.service` comes before `systemctl start systemd-resolved.service`; it fails on 2.1.27. The rig check is
the next rig-1b-takeover run (`T2.rollback`).

## Related

report-106 (the same runs: the default route of protocol boot), R-APPLY-39 and R-APPLY-40 (the apply frees port 53 and stops resolved).
