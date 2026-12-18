# report-142: a save through the API or dmzctl drops the comment heading node.yml and dmzd.yml

**Status:** open
**Found:** 2026-12-16, on branch `ui-dev`, while building the Advanced tab's dmzd.yml editor (R-API-34): merging `examples/home/node.yml` and `dmzd.yml` and splitting the result gives both files back without their first comment block
**Area:** config (`internal/config/split.go`, the two-file layout of R-CFG-58, R-CFG-59)
**Requirements:** R-CFG-58 (Split: "comments kept"), R-CFG-59
**Severity:** medium: no setting changes, but every save of a merged document (a confirmed apply with `save`, from the page or the API; the `dmzctl` edit commands, which write through `config.WriteFile`) removes the operator's header notes from both files, without a word

## What happens

The comment above the first key of each file (in the examples, the block that says what the file is and how to install it) is the head comment of its `schema_version` key. `Merge` keeps `schema_version` once by appending a new key node (`split.go` lines 152 and 154), not the file's own, so both head comments are lost; `Split` then writes both files without them. Comments anywhere else survive.

## Expected

Each file keeps its own heading comment across a merge and a split: node.yml's with node.yml, dmzd.yml's with dmzd.yml.

## Reproduction

`config.Split(config.Merge(node, shared))` on `examples/home/node.yml` and `examples/home/dmzd.yml`: neither output starts with its `#` lines.

## Where in the code

`internal/config/split.go`, `MergeWarn` (the `schema_version` key) and `Split` (the key it puts at the head of each file).

## Fix and test

Not made. The merged document must carry both heading comments in a way `Split` can give each back to its file (for example node.yml's as the document's head comment and dmzd.yml's on the first shared key), with a test that a merge and a split return both files' leading comments unchanged.

## Related decisions

Q-CFG-11 (the two files), Q-WEB-18 (the Advanced tab edits dmzd.yml).
