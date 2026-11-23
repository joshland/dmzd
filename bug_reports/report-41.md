# report-41: `dmzctl host adopt` writes the machine's hostname verbatim, so the draft fails its own validation on a box with a fully qualified name

- **Status:** fixed in 1.40.75 (rig proof pending: `rig-1b-takeover` T1.config and T2.config)
- **Found:** 2026-11-21, rig run 741 (`rig-1b-takeover`, hosta-2): `dmzctl validate` on the draft of `dmzctl host adopt --write --force` said `hostname: required, lowercase letters/digits/hyphens`.
- **Area:** cli (host adopt)
- **Requirements:** R-CLI-52 (the path `setup` or `adopt`, then `host check`, `validate`, `host takeover` of docs/install/INSTALL.md)
- **Severity:** high for the first field unit: the documented path stops at `validate` on any box whose hostname is not one lowercase label.

## What happens

`MakeDraft` (internal/ctl/host/discover.go) wrote `hostname: <the output of hostname>`. gateway.yml's `hostname` is one lowercase label (`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`).
A machine called `dmz-testhosta-2.ashbyte.com`, `Edge_01` or `FW` produced a draft that the validator refuses. The takeover would then refuse at its first check, with a message about the hostname the admin never typed.

## Expected

The draft validates. It takes the first label of a fully qualified name, lowercased, other characters turned into hyphens (trimmed, at most 63), `gateway` when nothing is left, and a note says what it did.

## Reproduction

`TestAdopt_RCLI52_DraftOfAnFQDNBoxValidates` (ParseNet with `Dmz-TestHostA-2.ashbyte.com`, MakeDraft, the core validator) failed before the fix; `TestAdopt_RCLI52_HostnameIsAValidLabel` is the table.

## Where in the code

`internal/ctl/host/discover.go` MakeDraft; the new `cleanHostname`.

## Fix and test

`cleanHostname` and a note in the draft's notes. Tests: `TestAdopt_RCLI52_HostnameIsAValidLabel`, `TestAdopt_RCLI52_DraftOfAnFQDNBoxValidates`. Not changed: the webbs form and the installer dialog take the host name the admin types and validate it.

## Related decisions

None.
