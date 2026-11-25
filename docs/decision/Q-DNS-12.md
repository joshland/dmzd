---
id: Q-DNS-12
title: "A box with dns off, a DHCP WAN and no wan.dns: take the resolvers from the lease?"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/network.md (the WAN .network), docs/spec/apply.md (R-APPLY-40)]
related: []
superseded_by:
---

# Q-DNS-12: A box with dns off, a DHCP WAN and no wan.dns: take the resolvers from the lease?

## Question

The WAN `.network` always says `UseDNS=no` (`internal/render/network.go:306`), and R-APPLY-40 writes only `wan.dns`. A box with dmzd's DNS off, a DHCP WAN and no `wan.dns` therefore resolves only through systemd-resolved's public fallback (found on the local KVM bed 2026-11-22). The takeover now copies the box's current servers into `wan.dns` (report-43 item 5), so a taken-over box is fine. A hand-written config is not.

## Options

- **A. `UseDNS=yes` on the WAN's DHCPv4 (and RA) only when dns is off and `wan.dns` is empty** (recommended). The box uses its ISP's resolvers, as any DHCP client does. Every other case stays as it is. No existing golden changes: every example with a DHCP WAN sets `wan.dns` (gateway-6in4, gateway-ha-shared-wan, -lab, -secondary). The proof needs a new example (the examples are the owner's) or a renderer unit test without a golden.
- **B. Validation refuses the case.** A DHCP WAN with dns off needs `wan.dns`. It's explicit, but a hand-written config fails where an ordinary router would work.
- **C. Leave it** (a doctor warning only).

## Recommendation

A. It is what an admin expects from a DHCP WAN, it is limited to the one case that is broken today, and it changes no golden.

## Decision

Owner (2026-11-25), verbatim: "Q-DNS-12: Option 1"

What it means: the first option, A: `UseDNS=yes` on the WAN's DHCPv4 (and RA) only when dns is off and `wan.dns` is empty; every other case unchanged. No golden changes (every DHCP-WAN example sets `wan.dns`), so it is proved by a renderer test, and by a new example if the owner adds one.

## Actions

- [ ] Renderer change with a named test (UseDNS=yes in exactly that case, no in every other); a golden only if the owner adds an example; a doctor note when the box resolves through the fallback.
