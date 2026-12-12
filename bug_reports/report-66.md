# report-66: `dmzctl restore --last-good` cannot undo a pair conversion (the NICs are not renamed back)

- **Status:** fixed in 2.1.82 (TestRestore_RCLI55_Report66_RenamesLinksBackWhenThePointNamesThemDifferently; the bed block after V13.primary-apply is still to run)
- **Found:** 2026-11-26, while planning `dmzctl ha add` (Q-HA-32), by reading the code; not reproduced on a box yet
- **Area:** restore points, link renaming
- **Requirements:** R-CLI-55, R-CLI-56, R-LINK-5, R-CLI-66
- **Severity:** medium: the documented undo of HA-CONVERT.md step 8 fails exactly when it is needed

## What happens

A pair conversion renames NICs (the shared WAN's physical NIC becomes `wan0p` with `wan0` on top, the HA NIC becomes `ha0`), which is why its apply
runs with `-e dmz_rename_links=true`. `dmzctl restore POINT|--last-good` (internal/ctl/backup/backup.go, `runRestore`) applies the point's
gateway.yml with `cli.ApplyDocument(c, doc, cli.ApplyOpts{Daemon: true, NoPoint: true})`: no `dmz_rename_links`. Going back to the standalone
document needs the NICs under their standalone names again, so the apply refuses with "These interfaces are not named as configured yet" (the same
refusal V13 met in the other direction) and the box stays a lone primary.

## Expected

A restore that changes NIC names renames them back (or says, before it changes anything, that it needs `-e dmz_rename_links=true` and the console).
HA-CONVERT.md's rollback table should then be right as written.

## Reproduction

Not run yet. On tests/vm: V13 up to `V13.primary-apply`, then `dmzctl restore --last-good --yes` on v13a; expected today: the refusal above.

## Where in the code

internal/ctl/backup/backup.go, `runRestore`; internal/apply/links.go (the rename refusal).

## Fix and test

Done (2.1.82): `restore` compares the apply's link list (name, MAC, kernel-name match) of the live document and the point's; when they differ it says so before asking and applies with `dmz_rename_links=true` (in-process, as `ha add` does). HA-CONVERT.md updated. Was the candidate: `restore` passes `dmz_rename_links=true` when the point's document names different links than the live one, and says so in its
diff; a local bed block for the restore after V13.primary-apply. Until then `ha add --revert` (R-CLI-80) is the tested way back, and HA-CONVERT.md
says to run `cp <standalone copy> /etc/dmz/gateway.yml && dmzctl apply -e dmz_rename_links=true` from the console.

## Related decisions

Q-HA-32, Q-HA-12
