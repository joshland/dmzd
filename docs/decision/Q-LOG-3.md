---
id: Q-LOG-3
title: "An operations journal, switched on by a flag, so that a field unit's failures can be read afterwards"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [M3 of docs/dev/AUDIT-2026-11-21.md]
spec: [docs/spec/logging.md]
related: [Q-LOG-1, Q-CLI-16]
superseded_by:
---

# Q-LOG-3: An operations journal for field debugging

## Question

Every field takeover so far (report-35 to report-40) failed on a fact about the box, and each report was rebuilt from the owner's memory and a few pasted
lines. What did dmzd run, in what order, and what answered? Nothing records that across `dmzctl`, the detached takeover run and the daemon's applies.

## Context

What exists: the API audit log (R-SEC-37, requests only), the takeover's own log file (`/var/log/dmz/takeover-*.log`), the webbs activity log (R-WEB-42),
and the systemd journal of each unit. None of them records the commands dmzd itself ran and their exit codes. Q-LOG-1 (a firewall event log) is a different
thing: firewall events, not operations.

## Options

- A: nothing new; FIELD-TEST.md lists what to save by hand (today).
- B: an operations journal, off by default, switched on by a flag (recommended).

## Recommendation

B, as an exception to the bring-up freeze: it makes M3 (the first field unit) debuggable.

## Decision

Owner (2026-11-21), verbatim: "I think that a dmzd journal should be implemented with some kind of settings/flag to cause journaling of all operations (yes, new feature, but intended to make field unit debugging possible)"

In plain words: an operations journal, allowed despite the freeze. The implementer chose the details (written in R-LOG-12; the owner may change them):
`dmzctl journal on|off|status|show` and `DMZ_JOURNAL=1`. The switch is a file under `/etc/dmz`, so it works before a `gateway.yml` exists. Each program
start and end, and each external command, is one JSON line in `/var/log/dmz/journal/` (mode 0600, 30 days). Stdin and the output of key-printing commands are
never recorded, and the values of secret-named arguments are blanked. A journal that cannot be written never fails the operation.

## Actions

- [x] R-LOG-12 in docs/spec/logging.md, test first, built (03e7d69, 1.40.74)
- [x] FIELD-TEST.md says to switch it on before the takeover (03e7d69); FIELD-RUNBOOK.md (M0) still to write
