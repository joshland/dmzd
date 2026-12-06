---
id: Q-CORE-4
title: "What becomes Go, and what are the programs called?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: []
related: [Q-DNS-4]
superseded_by:
---

# Q-CORE-4: What becomes Go, and what are the programs called?

> **Partly reversed** by [Q-HA-18](Q-HA-18.md): the HA guard stays a program of its own (`dmz-ha-guard`), outside dmzd; the rest of this decision stands (annotated by the decision audit 2026-12-05).

## Question

Which formula programs are rewritten in Go, and what are the daemon and the CLI called?

## Recommendation

The HA guard, `dmzctl` and `dmz-client` become Go. The rendered hook scripts stay shell. The lease-name daemon stays a separate Zig program.

## Decision

Owner (2026-10-26), verbatim: "acceptable (CLI name: "Keep dmzctl")"

`dmzd` is the Go daemon and absorbs the HA guard. The CLI stays `dmzctl` (a Go client of dmzd's API); `dmz-client` is ported to Go. `notify.sh`, `wan.sh`, `ipv6.sh`, `bird-gate.sh` and the dhcpcd hook stay shell for the first milestone. dmz-leased stays Zig.
