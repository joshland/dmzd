# report-48: every apply through dmzd that changes sysctl fails ("kernel.core_pattern": Invalid argument)

- **Status:** fixed in 1.40.83 (local KVM proof: tests/vm/flow.py V13; rig proof pending)
- **Found:** 2026-11-22, the local KVM scenario V13 (a standalone box converted to a shared-WAN pair, HA-CONVERT.md step 8): the primary's apply failed
  with `handler "reload sysctl" failed: sysctl --system: sysctl: setting key "kernel.core_pattern": Invalid argument`, and its rollback failed the same way
- **Area:** apply
- **Requirements:** R-APPLY-6 (the handler table), R-NET sysctl
- **Severity:** high: through the daemon (the documented way to apply) no change that touches `90-dmz.conf` can be applied: converting to HA, IPv6 on,
  any `sysctl:` key. Earlier tests missed it because the takeover's first apply runs in-process, outside dmzd.service

## What happens

The `reload sysctl` handler ran `sysctl --system`, which re-applies every file in `sysctl.d`, including the distribution's `50-coredump.conf`
(`kernel.core_pattern=|/usr/lib/systemd/systemd-coredump ...`). dmzd.service has a private mount namespace (PrivateTmp, ProtectHome,
ProtectKernel*, ReadOnlyPaths), and the kernel refuses a coredump pipe pattern written from a mount namespace other than the host's. The same command
outside the service works.

## Fix and test

The handler applies dmzd's own file only: `sysctl -e -p /etc/sysctl.d/90-dmz.conf` (`-e`: a per-interface key of a link that does not exist yet is skipped, as `--system` did; the engine sets it once the link appears. The other files are applied at boot and dmzd never changes them; the
`-` prefixes still make a missing key harmless). TestReloadSysctl_RAPPLY6_OnlyDmzdsOwnFile. Checked on the guest: `sysctl -p` of the file inside
the same sandbox succeeds.
