# report-117: the daemon keeps reading gateway.yml after the first apply splits it

**Status:** fixed in 2.1.68 (rig proof pending: the next `rig-fed-1a-stage` stage1 run)
**Found:** 2026-12-09, rig-fed-1a run 1427 (stage1, master fb1e7272, dmzd 2.1.67)
**Area:** config, api
**Requirements:** R-CFG-59, R-CFG-61
**Severity:** medium: until dmzd restarts, its plan, readiness and doctor views fail, and an apply confirmed through the daemon writes a `gateway.yml` that nothing reads

## What happens

dmzd started without `--config` on a box with only `gateway.yml` resolves the path once, at start. The first `dmzctl apply` after an upgrade splits the box (R-CFG-61): `node.yml` and `dmzd.yml` are written and `gateway.yml` is moved to `gateway.yml.bak-<date>`. The running daemon still reads `/etc/dmz/gateway.yml`:

    $ dmzctl converged  -> rc 1
        not converged:
          the configuration cannot be read or does not validate: open /etc/dmz/gateway.yml: no such file or directory

After the reboot of run 1428 the new daemon resolved `dmzd.yml` and `converged` passed. A confirm through the daemon in the window before a restart would write the document to `gateway.yml` (not the split layout, `config.WriteFile`), beside `node.yml`, where every reader ignores it (Q-CFG-13).

## Expected

R-CFG-61: the split is done by the apply, once, with nothing else for the admin to do. The daemon reads what is in force on disk (R-CFG-59).

## Reproduction

A one-file box, dmzd running, `dmzctl apply` (the split), then `dmzctl converged` or `dmzctl plan` through the daemon.

## Where in the code

`cmd/dmzd/main.go` `cmdServe`: `*cfgPath = config.Path(os.Getenv)` once; `internal/api` used `Service.ConfigPath` as fixed.

## Fix and test

`Service.ResolveConfig`: a daemon started without `--config` resolves `config.Path` at each use; with `--config` the path stays as given. Test `TestService_RCFG59_FollowsTheSplitMadeWhileRunning` (fails with the fixed path).

## Related decisions

Q-CFG-11, Q-CFG-13.
