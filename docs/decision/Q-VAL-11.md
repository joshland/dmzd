---
id: Q-VAL-11
title: "A remote network equal to a relay subnet of its zone: refuse it as an overlap, or accept it"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/validation.md (R-VAL-443)]
related: [Q-FW-13, Q-DHCP-2, Q-RTG-4]
superseded_by:
---

# Q-VAL-11: A remote network equal to a relay subnet of its zone

## Question

The first field unit (2.0.2) listed two DHCP relay subnets of a zone also under that zone's `remote_networks`, and `dmzctl validate` refused both: "lan[0].remote_networks[0]: 10.12.1.0/24 overlaps lan[0].dhcp.relay_subnets[0] (10.12.1.0/24)". R-VAL-443 refuses any overlap, because a relay subnet is already a client network of its zone (R-NAT-7: masquerade, resolver, time service, legal source, forward and SNAT target). Keep refusing, or accept the case?

## Decision

Owner (2026-11-25), verbatim: "We'll confuse people.  If the remote_entworks ad relay_subnets match, I think we should simply accept this. I didn't even realize that this was policy.  dhcp relay looks like a side affect not an endorsement - even though the logic chain is impeccable."

What it means: a `remote_networks` entry **equal** to a relay subnet of the **same zone** is accepted; the network is a client network once, exactly as either list alone makes it, and every rendered list (the `lan_nets` set, the antispoof rule, the resolver ACL, the time service) names it once. Every other overlap stays refused: a remote network wider or narrower than a relay subnet, one equal to another zone's relay subnet, a zone network, the WAN, the HA networks, a static route, another remote network.

## Actions

- [x] R-VAL-443 amended; the validator exception (TestRemoteNetworks_RVAL443_Section cases "equal to a relay subnet of its zone", "wider than a relay subnet"); the antispoof rule built from ClientNets, which lists each network once (TestRemoteNetworks_QVAL11_EqualToARelaySubnetIsListedOnce).
