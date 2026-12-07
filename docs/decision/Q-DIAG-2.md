---
id: Q-DIAG-2
title: "Evidence windows: bounded, tagged packet captures that look for leaks and wrong mangling around a change, on the rigs and as a field command"
status: open
raised: 2026-12-07
decided:
decider: owner
blocks: []
spec: [docs/spec/cli.md R-CLI-100]
related: [Q-DIAG-1, Q-FW-19, Q-HA-47, Q-HA-44]
superseded_by:
kind:
---

# Q-DIAG-2: Evidence windows: bounded, tagged packet captures that look for leaks and wrong mangling around a change, on the rigs and as a field command

Decision: A field command is wanted; its name, probe set and limits are open. The rig and bed helper (tests/rig/evidence.py) needs no decision and is built first.

## Question

report-111 (the shared-WAN standby sent its own traffic out of its LAN port with the WAN address as source) and report-84, report-99 were found by an operator or a late rig run, not by a check that watches the wire. The counters (`nat_leak`, `tunnel_leak`) say a packet was dropped, not what it was. The owner asked (2026-12-07) for evidence collection tied to changes of firewall policy, tunnel handling and similar: short, bounded `tcpdump` captures on every interface that takes part in a routing or traffic decision, looking for traffic with wrong mangling or a leak, with the output tagged (a timestamp and a custom message) so it can be judged at once or later from Loki.

## Context

- `dmzctl diag --since/--until` (R-CLI-100) already collects the journal for a window; rig journals reach Loki through `tools/alloy-add.sh`.
- Several rig suites run ad-hoc tcpdumps (suite_b, suite_i, suite_w); none shares a tag, a bound or a definition of a leak.

## Design (proposed)

- A **probe** is one bounded capture: interface, BPF filter, at most N packets and S seconds, a short snaplen. A **window** wraps a change (an apply, a tunnel up or down, a takeover) with a begin line, one line per captured packet and an end line, written to the journal under the identifier `dmz-evidence` as `key=value` fields (run, block, node, interface, probe).
- Each window ends with a verdict line (`matched`, `control`, `verdict=clean|leak|blind`). Every leak probe has a **control** capture of the expected flow on the same interface, so a window that saw nothing because it was blind is not read as clean.
- The interfaces and filters come from the rendered plan, not from a fixed list: WAN (a LAN, tunnel, private or 100.64/10 source), LAN (the shared WAN address as a source, report-111), tunnel and VPN interfaces (the WAN address or an untranslated LAN source, report-99), the HA link (anything that is not the sync, VRRP or the heartbeat), a shared-WAN standby's WAN NIC (any frame, the one-MAC proof) and a martian or bogon source anywhere.
- **Rigs and bed (no decision needed, built first):** `tests/rig/evidence.py` wraps the apply blocks and the F, G, IP, N and W phases; N10.standby-internet (report-111) is the first use.
- **Field command (this record):** `dmzctl evidence` runs the same probes on a unit, around an apply or for a stated time, so an admin can answer "is it leaking" without knowing tcpdump.

## Options

For the field command:

- **A: a command that runs the plan-derived probes** (`dmzctl evidence [--around-apply] [--for 60s] [--anonymize]`), writes tagged lines to the journal and prints the verdicts. Needs root and tcpdump or a built-in capture; bounded by count and time.
- **B: only a flag on `dmzctl diag`** that adds a window of captures to the R-CLI-41 archive. Smaller, but the verdict is not shown to the admin at once.
- **C: rig only.** No field command.

Open details for the owner: the name; whether captured packet lines may leave the box (they carry addresses; `--anonymize` of Q-DIAG-1 applies); the default bounds; whether an apply runs a window by default or only on request (CPU and disk on a small unit).

## Recommendation

A, with the bounds fixed in code (never more than 1000 packets or 120 s per probe), no window on an apply unless asked, and the anonymizer of Q-DIAG-1 on any export. B can be the first step if A needs the verdict printing later.

## Decision

Owner (2026-12-07), verbatim: "1. yes, the field command can help admins troubleshoot.  2. that seems fine."

The field command is wanted. The owner has not yet chosen between A and B, the name, or the defaults; the rig and bed helper goes ahead. Until the rest is answered, no requirement is written for the command.

## Actions

- [x] tests/rig/evidence.py and its first use in N10.standby-internet (no decision needed; written and judge-tested, not yet run on a rig).
- [ ] Owner: A or B, the name, the defaults.
- [ ] Spec requirement and contract for the command, tests, an admin guide.
