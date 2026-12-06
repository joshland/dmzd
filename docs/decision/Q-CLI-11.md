---
id: Q-CLI-11
title: "vpn explain --from: an address outside the peer's networks"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md R-VPN-22, formula:R-VPN-26, formula:docs/spec/13-cli.md R-CLI-28]
related: [Q-FW-4]
superseded_by:
---

# Q-CLI-11: vpn explain --from: an address outside the peer's networks

## Question

Q-FW-4 adds `dmzctl vpn explain PEER --to IP --from IP`: the source address of the packet being asked about. What when `--from` is not one of the peer's
networks?

## Context

A client peer has one address, so by default the source is that address. A site peer carries networks (its `remote_prefixes`), and a packet from
the site can have any source inside them; without `--from`, `explain` reads the question as "any source of the peer" (the formula's reading), which can
be wrong when a rule matches one source only. The firewall only forwards a packet into a tunnel if its source is in the peer's networks (the reverse path
check), so a `--from` outside them describes a packet that never arrives. The Go version refuses it: `--from: <ip> is not one of <peer>'s networks`. R-CLI-28 does
not list `--from` at all; Q-FW-4 asked for it.

## Options

- **Refuse** (Go today).
- **Answer anyway**, with a note that the firewall would drop the packet before the policy sees it.

## Recommendation

Refuse: the answer to an impossible question would mislead. Add `--from` to R-CLI-28.

## Decision

Owner (2026-10-27), verbatim: "3. recommendation accepted"

`vpn explain --from` refuses an address that is not one of the peer's networks (`--from: <ip> is not one of <peer>'s networks`), and `--from` becomes part of R-CLI-28.

## Actions

- [x] `internal/vpnexplain` and `internal/ctl/vpn` already refuse it
- [ ] R-CLI-28 gets `--from` when the spec text moves to dmzd (the formula's copy is not edited) (still open: R-CLI-28 has no `--from` (decision audit 2026-12-05))
