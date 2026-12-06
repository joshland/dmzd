---
id: Q-CFG-13
title: "A gateway.yml beside node.yml: refuse the apply, or warn?"
status: decided
raised: 2026-12-05
decided: 2026-12-05
decider: owner
blocks: []
spec: [config.md R-CFG-58, config.md R-CFG-59, config.md R-CFG-61]
related: [Q-CFG-11, Q-CFG-12]
superseded_by:
kind:
---

# Q-CFG-13: A gateway.yml beside node.yml: refuse the apply, or warn?

Decision: C: refuse while a gateway.yml beside node.yml is newer than node.yml (an edit after the split); warn while it is older (a leftover).

## Question

bug_reports/report-101: once the split layout is in force (`node.yml` exists, R-CFG-58), a `gateway.yml` written afterwards is never read and nothing
says so. The rig-fed harness wrote three changed documents to `gateway.yml` in run 1280; all three applies returned 0 and applied the old document.
An admin who edits `gateway.yml` out of habit after the 2.1 upgrade, or restores the `.bak`, gets the same silence. The spec says nothing about the case.

## Options

- **A. Refuse.** `dmzctl apply` (and the daemon's apply) refuses while `gateway.yml` and `node.yml` both exist: "gateway.yml is not read since the split
  (node.yml is in force); move your change into dmzd.yml or node.yml, or remove gateway.yml". Cost: a box with a stray file cannot apply until it is moved.
- **B. Warn.** The apply goes on with the split files; `apply`, `validate` and the doctor warn and name both files. Cost: easy to miss in a script.
- **C. A then B for one release:** refuse when `gateway.yml` is newer than `node.yml` (an edit after the split), warn when it is older (a leftover).

## Recommendation

C. A `gateway.yml` newer than the split is almost always an edit someone expects to take effect, and refusing is the only way they find out. An older
one is a leftover and a warning is enough.

## Decision

Owner (2026-12-05), verbatim: "q-cfg-13: option C"

Every reader of the configuration (`config.ReadFileWarn`: the daemon, `dmzctl apply`, `validate`, the doctor) looks for `gateway.yml` beside `node.yml`.
Newer than `node.yml`: an error that names both files and the way out. Older: a warning, the split files are read.

## Actions

- [x] Spec: R-CFG-59 (reading) says what happens to a `gateway.yml` beside `node.yml`.
- [x] Code with tests first (`config.ReadFileWarn`, the apply's message, the doctor row `config.legacy`; 2.1.23); report-101 closed.
