# report-101: a gateway.yml written beside node.yml is ignored without a word

- **Status:** fixed in 2.1.23 (Q-CFG-13 option C: refused while newer than node.yml, a warning while older)
- **Found:** 2026-12-05, rig-fed run 1280 (stage2 on 2.1.21)
- **Area:** configuration reading (internal/config), `dmzctl apply`, the doctor
- **Requirements:** R-CFG-58, R-CFG-59, R-CFG-61
- **Severity:** medium for the field: an admin who edits `gateway.yml` out of habit after the 2.1 upgrade changes nothing, and nothing tells them

## What happens

The first apply of 2.1 splits `/etc/dmz/gateway.yml` into `node.yml` and `dmzd.yml` and keeps the old file as `gateway.yml.bak-<date>` (R-CFG-61). From then
on the split layout is in force (R-CFG-58: "in force when `node.yml` exists"), and `config.Path` is `dmzd.yml`. A `gateway.yml` written afterwards (by an
admin restoring the backup, by a script or harness written for 2.0, by `scp` from another box) is never read. `dmzctl apply --check` plans `changed=0`, the
apply succeeds, and no message names the ignored file.

Rig evidence: the rig-fed harness wrote each stage2 block's document to `gateway.yml`; the three applies (dhcp, dns, routing) all returned 0 and applied
the stage1 document. Kea, dnsdist and bird were never configured, and the checks failed downstream (`FD.S2.DH.*`, `FD.S2.DN.*`, `FD.S2.RT.*`).

## Expected

Not ignored silently. A `gateway.yml` with a `node.yml` beside it is either refused by `apply` with a message that names both files and the way out
(`dmzctl migrate split` again, or remove it), or at least warned about by `apply`, `validate` and the doctor.

## Reproduction

On a 2.1 box after its first apply: write a changed document to `/etc/dmz/gateway.yml`, run `dmzctl apply --check`: no change is planned and nothing is said.

## Where in the code

`config.Path` and `config.ReadFile` (internal/config/split.go): the split layout wins when `node.yml` exists; nothing looks at `gateway.yml` then.

## Fix and test

Open: the owner's choice between a refusal and a warning (a decision record). The harness was fixed on its side (tests/rig/fed_stage.py `write_config`
removes the split files, so the next apply splits the new document; tests/test_fed_stage.py `SplitLayout`).

## Related decisions

Q-CFG-11 (the two files), Q-CFG-12.
