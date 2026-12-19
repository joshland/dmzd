# report-162: A Debian upgrade leaves the old dmzd running beside the new dmzctl

**Status:** fixed (rig proof pending: the next Debian upgrade on rig-deb)
**Found:** 2026-12-19, the owner on rig-deb-a (Debian 13): `dmzctl` 2.5.11, the daemon still 2.1.97 after the packages were upgraded
**Area:** packaging (`packaging/debian/dmzd.postinst`)
**Requirements:** R-APPLY-65 (new), R-APPLY-49, R-CLI-16
**Severity:** medium: an apply through the daemon runs older code than `dmzctl apply --check` showed; nothing is lost, but what the admin checked is not what is applied

## What happens

The Debian `postinst` reloads systemd, loads the AppArmor profile and migrates secrets, and never restarts dmzd. After `apt upgrade` the
running daemon is the old binary until the next reboot or a manual restart. `dmzctl apply --check` renders in-process with the new code, a plain
`dmzctl apply` goes through the daemon (R-CLI-16), so the check and the apply came from two versions (2.5.11 and 2.1.97 on rig-deb-a). The Arch
`post_upgrade` and the RPM `%post` already `try-restart` dmzd on an upgrade; Debian was the exception.

## Expected

An upgrade restarts a running daemon on the new binary on every family; a stopped daemon stays stopped; a first install starts nothing.

## Reproduction

Install dmzd N on Debian, start dmzd, `apt install` dmzd N+1: `journalctl -u dmzd | grep 'API on'` still names N.

## Where in the code

`packaging/debian/dmzd.postinst`, the `configure` branch.

## Fix and test

`configure` with a previous version (`$2`, set by dpkg on an upgrade) runs `systemctl try-restart dmzd.service` after the daemon-reload.
TestUpgrade_RAPPLY65_EveryPackageRestartsARunningDaemon runs the Debian script and the Arch `post_upgrade` with a stub systemctl (first install:
no restart; upgrade: daemon-reload, then try-restart) and reads the RPM `%post`; it fails on the old postinst.

## Related decisions

Q-PKG-9 (the Debian package). Owner, 2026-12-19: "we should fix debian, we don't want upgrades to leave outdated daemons runnning."
