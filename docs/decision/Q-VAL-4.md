---
id: Q-VAL-4
title: "HA with a SLAAC WAN"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md R-VAL-328, formula:docs/spec/07-ipv6.md]
related: [Q-FEAT-3]
superseded_by:
---

# Q-VAL-4: HA with a SLAAC WAN

## Question

HA with `wan.ipv6: {mode: slaac}` validates, although the rule text says only `tunnel` works with HA (schema.py:1758). Refuse it?

## Context

What happens today. R-VAL-328 ("with ha only mode 'tunnel' is supported") runs only when the config has at least one IPv6 prefix. A SLAAC WAN has no configured prefix (the ISP's router advertisement supplies it), so a config with HA, a SLAAC WAN and **no LAN IPv6** skips the check and is accepted. As soon as the LAN gets `ipv6`, the same WAN is refused.

What the accepted config does: each node takes its own SLAAC address from the ISP. Nothing about IPv6 moves on failover (the VRRP instance is IPv4). The LAN has no IPv6. So the only effect is that each firewall has IPv6 for its own traffic (package updates, the resolver's upstream queries); clients do not.

Why it matters: it is inconsistent (the message says one thing, the check does another), no golden and no rig run cover it, and the user cannot tell from validation whether they have "IPv6 with HA" or not.

## Options

- Refuse it, as the message says (one error golden). Lift it when IPv6 with HA has a shared WAN address.
- Allow it on purpose as "node-only IPv6": each node uses IPv6 for itself, the LAN stays IPv4. Change the message to say so, add a golden and a rig check.

## Recommendation

Refuse it now (the first option); node-only IPv6 can come back as a feature with a test.

## Decision

Owner, first answer (2026-10-27), verbatim: "need more explanation"

Owner (2026-10-27), verbatim: "my local single-provider test doesn't provide IP6, others do, there will be circumstances where the firewall will have a SLAAC WAN from the provider, but the LAN will not. We probably need to permit the admin to decide if ip6 will be allow internally, and whether to use the provider ip6 or the HE ipv6. If we use the provider IP6, we need to NAT the 6 traffic to the provider supplied address(es). We can permit the firewall to only have ip6, but if we have no ip6 internally, this will uneedd."

Read as:

1. **HA with a SLAAC WAN and no LAN IPv6 is allowed on purpose** ("node-only IPv6"): each node uses the provider's IPv6 for its own traffic. It is permitted, not required;
   with no IPv6 inside, the admin may equally leave the WAN without IPv6. The message of R-VAL-328 changes to say what is supported, and a golden and a test pin the case
   (a formula change, reported as a deviation per Q-PAR-1).
2. **IPv6 inside is the admin's explicit choice, and so is its source:** the provider's IPv6 (SLAAC WAN) or the HE tunnel. With the provider as the source, LAN IPv6
   traffic is NATed to the provider-supplied address(es). That is new: the formula routes IPv6 and has no NAT66. It is a feature, [Q-FEAT-3](Q-FEAT-3.md).
3. Until Q-FEAT-3 is built, HA with a SLAAC WAN *and* LAN IPv6 stays refused, as today.

Owner (2026-10-27), verbatim: "ok"

The reading above is confirmed.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: R-VAL-328 runs whenever `wan.ipv6` is set, refuses only SLAAC with LAN IPv6, and says so; an error golden and a valid golden for node-only IPv6 with HA
- [ ] Spec 02 and 07: the rule and the deviation
- [ ] Design LAN IPv6 source selection and NAT66 (Q-FEAT-3)
