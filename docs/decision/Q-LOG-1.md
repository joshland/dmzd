---
id: Q-LOG-1
title: "A firewall event log: ring buffer, JSON lines, Loki as the home"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/logging.md]
related: [Q-HA-21]
superseded_by:
---

# Q-LOG-1: A firewall event log: ring buffer, JSON lines, Loki as the home

## Question

Role changes and other key events leave no history (the HA notify hook writes only the current state to /run/dmz/ha.state). Should dmzd keep an event log, and where does it live? Raised from Fable's FS-HA-32 (role history with cause).

## Decision

Owner (2026-11-11), verbatim: "Events should survive Maybe we should condier a future plan for this detail, I wanted to create a firewall event log.  The event log should be small and efficient, it should operate like a message queue, but I think that's overkill.  Ideally, it should store events in memory.  The admin may decidde to store them locally on the device, but I think that the natural home is Loki, not the firewall.  We currentyl don't have any loki/grafana-alloy integration, but that is my plan.  I want to track key events, role change, and other things in a log which can be retrieved by the mcp.  It should have some kinda memory-limited ring buffer, similar to the idea of the kernel log. Messages should be kept small, but have a format that can be json or transofrmed to json.  A compressed zram store."

Then (2026-11-11): "Acceptable, just be sure we ahve the decision and the spec/plan update logged"

A future plan, not built: docs/dev/design/event-log.md. Until it exists, role history is a runtime file under /run/dmz and does not survive a reboot. The cap, zram as feature or host setup, and the shipping source (journal or file) are open points for when the work starts.

Owner (2026-11-11), added the same day, verbatim: "One additional note - in vip-ha we should have our peers logs as well as our own."

In vip-ha each node also keeps its peer's events, in a second capped ring, read-only and best effort; see docs/dev/design/event-log.md.

## Actions

- [x] Plan written: docs/dev/design/event-log.md (543d40b).
- [ ] Spec: a section and requirements in docs/spec/logging.md when the work starts (not built).
- [ ] Event ids in docs/admin/ALERT-CATALOGUE.md or a sibling catalogue, with a test.
