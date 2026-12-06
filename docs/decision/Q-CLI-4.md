---
id: Q-CLI-4
title: "dmzctl: in-process or an API client?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md]
related: [Q-APPLY-6]
kind: project
superseded_by:
---

# Q-CLI-4: dmzctl: in-process or an API client?

## Question

The formula's `dmzctl` runs its logic in-process as root on the box. The spec says the Go `dmzctl` becomes an API client of `dmzd`; there is no API yet (it comes after parity). Which does dmzctl do, and when?

## Recommendation

In-process now, behind interfaces, so an API client can replace the local path later.

## Decision

Owner (2026-10-27), verbatim: "dmzctl in-process is only workable locally, and via API brings additional complexity - long-term, the API will haev to be the way, but local is also an option, if the user is running as root on the node."

`dmzctl` runs in-process, as root on the node (the state at parity). The API is the long-term path and arrives after parity. The local mode stays an option for a user who is root on the node. The commands keep their tools, files and clock behind the `cli.Ctx` and runner interfaces so a client can be added without rewriting them.

## Actions

- [x] `internal/cli`: Ctx with injectable streams, runner and clock; commands in `internal/ctl/*`
- [ ] After parity: the API and a client mode of dmzctl (the former platform spec); local mode stays for root on the node
