---
id: Q-ALERT-4
title: "A critical alert when the WAN is set to DHCP and the node that should hold it has no lease, and one for an address that is up twice"
status: decided
raised: 2026-11-29
decided: 2026-11-29
decider: owner
blocks: []
spec: [docs/spec/alerts.md, docs/admin/ALERT-CATALOGUE.md, docs/spec/doctor.md]
related: [Q-ALERT-1, Q-HA-32]
superseded_by:
---

# Q-ALERT-4: A WAN lease alert, and a duplicate-address alert

## Question

Owner (2026-11-29), verbatim: "We clearly need a significant alert if dhcp on wan fails when we have dhcp configured for wan."

Which alert, on which nodes, after how long, and should the same change also catch the duplicate address that caused the outage?

## Context

- report-73. A failed `ha add` left the unconfirmed second box holding the LAN gateway address and the same public WAN address as the first node. The
  provider blocked the uplink, and after the second box was shut down by hand the first node did not get its WAN back. Nothing in dmzd said so.
- Today AL-WAN-1 fires only when the WAN interface is gone or has no carrier. A WAN with carrier but no lease, or dhcpcd not running, raises nothing.
  Neither does an address that another machine also answers for.

## Options

- A. **AL-WAN-2 (problem, critical): the WAN is `dhcp` and the node that should hold it has no IPv4 lease for 30 s.** "Should hold it" means a
  standalone node, or the HA node that is MASTER or holds the shared WAN; a standby without the lease is normal. The reason names dhcpcd's state and
  its last lines, and the do-text says: check the cable and modem, and whether the provider blocked the MAC; `dmzctl doctor`. Doctor shows the same as a
  defect.
- B. A, plus **AL-NET-9 (problem, critical): an address of this node is up twice.** The WAN address or a LAN gateway address is answered from another
  MAC: a periodic `arping -D` from the node that holds it, keepalived seeing a second MASTER, or the kernel's duplicate-address notice for IPv6. On an HA
  pair it names the peer if the other MAC is the peer's. That is the condition that caused report-73's outage, seen directly.
- C. A only, with the duplicate check left to report-73's fix (the way back never leaves two holders).

## Recommendation

B. A says the WAN is gone, and the duplicate check says why, in the case that hurt most. Both are cheap. The 30 s for A covers a normal renewal and a
modem restart; it is a constant first.

## Decision

Owner (2026-11-29), verbatim: "q-alert-4: option b; q-ha-36: add a --no-journal option.  If it's not set, we journal; q-ha-37: options c, no takeover until confirmed;"

Option B:
- **AL-WAN-2** (problem, critical): the WAN is `dhcp` and the node that should hold it (a standalone node, or the HA node that is MASTER or holds the
  shared WAN) has had no IPv4 lease for 30 s. Doctor shows the same as a defect.
- **AL-NET-9** (problem, critical): an address of this node (the WAN address or a LAN gateway address) is answered from another MAC. On an HA pair it
  names the peer when the other MAC is the peer's.

## Actions

- [x] alerts.md R-ALERT-10 and R-ALERT-11; ALERT-CATALOGUE.md rows; doctor.md R-DOC-9 (2.0.29).
- [x] The rules in the engine (`internal/addrwatch`, `alerts.WANLeaseConds`, `alerts.DuplicateConds`), with tests that name the requirements; dmzd.service allows AF_PACKET for `arping`.
- [x] A bed scenario: V19 (the ISP stops answering DHCP; another machine takes the WAN address).
