---
id: Q-SEC-10
title: "What follows from the review of the 2.5.7 fixes?"
status: decided
raised: 2026-12-17
decided: 2026-12-17
decider: owner
blocks: []
spec: [docs/spec/security.md R-SEC-39 R-SEC-57 R-SEC-59 R-SEC-60, docs/spec/firewall.md R-FW-50, docs/spec/ipsec.md R-IPSEC-11, docs/spec/config.md]
related: [Q-SEC-9, Q-CFG-4, Q-FW-20, Q-VPN-2]
superseded_by:
kind:
---

# Q-SEC-10: What follows from the review of the 2.5.7 fixes?

Decision: Fix all of it in 2.5.8: secret file contents are encoded, an HA pair that publishes names its peer, and the remaining credential targets need admin.

## Question

A second internal review of 2.5.7 confirmed its fixes and found that the content of secret files, which 2.5.7 did not bound, reaches swanctl.conf as syntax; that a
VIP pair does not know its peer's LAN address and so cannot refuse it as a published server; and three smaller items. The work on them found a sixth:
`sysctl.dangerous` accepts any kernel setting.

## Options

- **A. Encode the pre-shared key** as strongSwan's `0s<base64>`, keeping keys already in strongSwan's `0x`/`0s` form as they are and warning where a key's
  meaning changes; refuse syntax characters at the writers as well.
- **B. Only refuse at the writers.** Cost: a key already on disk stays raw.
- For the peer: **(a)** check the peer's addresses from pair facts at plan time; **(b)** a firewall rule on each node against the other's LAN address;
  **(c)** require `ha.peer_lan` when a VIP pair publishes.

## Recommendation

A, and (c): (b) guards only the address (c) already refuses, and the two nodes reach each other's API over the admin overlay, not the LAN.

## Decision

The assistant proposed (2026-12-17) to fix all six findings in 2.5.8, with A for the keys and `ha.peer_lan` required on an HA pair that publishes, a document
without it being refused at its next change. The owner: "yes, please fix it."

`sysctl.dangerous` (report-156) was found while the coverage test for the last item was built; it is the class Q-SEC-9 closed (the apply role must not reach
root), so it is fixed with the rest: the settings that run a program are refused and the section needs admin.

Open: the peer's addresses in a VIP pair's other LAN zones are in no document (R-FW-50 gap).
