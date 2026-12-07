# report-110: an Arch upgrade restarts dmzd under the unit it had before the upgrade

- **Status:** fixed in 2.1.49
- **Found:** 2026-12-06, a field unit upgraded to 2.1.48: the report-108 failure (`lua_atpanic` validating dnsdist.conf) was still there
- **Area:** packaging/arch/dmzd.install (`post_upgrade`)
- **Requirements:** R-SEC-25 (unit confinement; the unit is what changed)
- **Severity:** medium: a change to dmzd.service reaches a running box only at its next boot or a manual `systemctl daemon-reload`

## What happens

`post_upgrade` runs `systemctl try-restart dmzd.service`. pacman reloads systemd in its `30-systemd-daemon-reload` hook, which runs after the
transaction, so at the restart systemd still holds the old unit. dmzd came back on the new binary inside the old sandbox, with
`MemoryDenyWriteExecute=yes`, and the apply failed as before.

The rpm's `%post` reloads systemd before its try-restart and does not have this fault.

## Fix and test

`post_upgrade` runs `systemctl daemon-reload` before the try-restart. `TestPackage_RSEC25_UpgradeReloadsBeforeRestart` checks both packages and fails
on the old script.

On a box already on 2.1.47 or 2.1.48: `systemctl daemon-reload && systemctl restart dmzd`.
