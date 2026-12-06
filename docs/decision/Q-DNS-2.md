---
id: Q-DNS-2
title: "Hosts behind a site tunnel and the dnsdist ACL"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md, formula:docs/spec/04-firewall.md]
related: []
superseded_by:
---

# Q-DNS-2: Hosts behind a site tunnel and the dnsdist ACL

## Question

Hosts behind a site tunnel are allowed to port 53 by the firewall (`remote_prefixes`) but not by dnsdist's ACL (the tunnel subnet only). Serve them or not?

## Decision

Owner, first answer (2026-10-27), verbatim: "As a rule, remote hosts should be allowed, but if we have a protocol routed tunnel, this will be complicated. We should support responding to dns, by default, and dnsdist should allow it. If they want to block it, it should be done with firewalling"

Owner (2026-10-27), verbatim: "confirmed, we controlit through firewall policy only."

Remote hosts are served by default, and who may query is decided by firewall policy only. dnsdist's ACL admits any source and dnsdist listens only on internal addresses; the firewall's port-53 rules are the policy (the WAN stays closed there, R-SEC). This also covers routed tunnels whose prefixes are learned, not configured.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: the dnsdist ACL (`0.0.0.0/0`, `::/0`) with golden changes; check that dnsdist binds only internal addresses
- [ ] Spec 06: the ACL rule and the deviation; spec 04: port 53 admitted per zone and tunnel as the only control (tracked in not-built.md "Decided, not built" (decision audit 2026-12-05))
