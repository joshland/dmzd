# report-37: the first takeover of a box whose NICs are named differently from the config stops at "not named as configured yet"

- **Status:** fixed (1.40.58: `--rename-links` on takeover and bootstrap, hint), field proof: the first field unit (x762, 2026-11-25), taken over with `--rename-links`
- **Found:** 2026-11-20, owner field test on dmzd-0 after the reboot: report-36's nft failure was a kernel without its modules (resolved by reboot, owner: "assuming this is a kernel module problem"); the next takeover installed everything, then the apply stopped: wan0 (bc:24:11:bb:58:5b) and vtnet1 are not named as configured.
- **Area:** internal/ctl/host, internal/ctl/bootstrap

## Cause
`dmzctl host takeover` ran the apply without `dmz_rename_links`; on any box whose NICs have other names than the config's the first takeover therefore always stops (the .link files are installed, udev renames only at its next run). The rollback was right; the way forward was not offered.

## Change
`host takeover --rename-links` (and `bootstrap --rename-links`) set `dmz_rename_links=true`; when the apply stops for this reason the takeover prints the command and the reboot alternative. `host check` also requires `/lib/modules/$(uname -r)` and loadable nf_tables/nf_conntrack (report-36's known problem). Tests: TestTakeover_RCLI52_RenameLinksHint, TestCheck_RCLI52_RequiredAndIgnored (kernel modules rows).
