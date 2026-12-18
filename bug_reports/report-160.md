# report-160: `dmzctl validate --peer` reads the peer's dmzd.yml without its node.yml

**Status:** fixed (not yet released)
**Found:** 2026-12-17, checking a split-ha pair written as node.yml + dmzd.yml per node
**Area:** CLI (`internal/cli/core.go`, `validateFile`)
**Requirements:** R-CFG-59, Q-HA-11
**Severity:** low: a false refusal, never a false pass; the pair's own sync check is not affected

## What happens

`dmzctl validate dmzd.yml --peer PEER/dmzd.yml` reads this node's document through `config.ReadFile` (node.yml merged, R-CFG-59) but the
peer's with a plain file read. The LAN zones are in node.yml, so every split-config pair is refused with `zone lan0: present here, absent
on the peer`, even a file compared with itself.

## Expected

Both sides are read the same way; a pair whose shared keys agree passes.

## Fix and test

The peer is read with `config.ReadFile`. `TestValidate_RCFG59_PeerIsTheMergedDocumentToo` (internal/cli/split_test.go) compares a split
document with itself; it fails on the old code with the message above.
