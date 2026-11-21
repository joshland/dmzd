---
id: Q-WEB-5
title: "A pair with only a WAN and a LAN NIC: how webbs carries the inter-node HA link"
status: decided
raised: 2026-11-19
decided: 2026-11-20
decider: owner
blocks: [R-WEB-13]
spec: [spec/webbs.md, spec/network.md, spec/shared-wan-lease.md]
related: [Q-HA-9, Q-HA-22, Q-WEB-1]
superseded_by:
---

# Q-WEB-5: A pair with only a WAN and a LAN NIC

## Question

Owner (2026-11-19), from a first HA setup in webbs: "Do we have to have a peer to peer link for the ha? I have Wan and Lan, but in the webbs ha setup it didn't ask me what to do with the inter-dmzd private link". What does webbs offer a box that has no third NIC?

## Context

- `internal/webbs/page.go:236` shows an "HA link" card (`haonly`: only for vip-ha and shared-ha) with a NIC choice; `internal/webbs/draft.go:245,278-281` requires `ha_mac`, a MAC distinct from the WAN and the LAN (`checkNICs`, `checkHA`). A pair therefore needs a dedicated third NIC.
- The product does not: `ha.link.kind: dedicated | vlan` (Q-HA-9, R-SW-37) and R-NET-6 allow the HA interface to be carried by a VLAN, on the LAN trunk for example. webbs never offers `kind: vlan`.
- A box with two NICs sees an HA card with an empty or exhausted NIC list and no way forward, or, if the card is hidden until a pair topology is chosen, no hint that a link is needed.

## Options

- A. Keep the dedicated NIC rule; say so up front in the form (a pair needs a third NIC or a VLAN) and refuse early with the reason. Cost: two-NIC boxes cannot be set up in webbs.
- B. Offer `ha.link.kind: vlan` in webbs: the admin picks "dedicated NIC" or "a VLAN id on the LAN or WAN NIC", and the draft writes `ha.link` with the VLAN. Cost: the LAN trunk must carry the VLAN (switch config), and the heartbeat shares a NIC with LAN traffic.
- C. B, plus a hint that names the risk (a shared NIC loses the heartbeat with the LAN) and the Q-WEB-1 pairing finding a peer on that VLAN.

## Recommendation

B with C's hint: it uses what the schema already supports and gives two-NIC boxes a supported path; the form states the third-NIC advice first.

## Decision

Owner (2026-11-20), verbatim: "ok, when we import the opnsense configs, we still need to be able to set the ha link - since this is a material change from the opnsense configuration."

Read with the owner's two-NIC pair (dmzd-0 and dmzd-1, 2026-11-20, imported without any `ha:` section): the import path offers the HA link and the shared addresses itself, as a dedicated NIC or a VLAN on the LAN NIC, with the shared-NIC risk said (options B and C). This is the import's `HAOptions` (R-MIG-14). The owner may correct the reading; the form flow (`draft.go`) still offers no VLAN link.

## Actions

- [x] Owner decides (2026-11-20): the import sets the HA link.
- [x] The import page, the CLI (`--ha-*`) and the converter write `ha` from the admin's answers (R-MIG-14, 1.40.63).
- [ ] The form flow (`internal/webbs/draft.go`, R-WEB-13) offers `ha.link.kind: vlan`.
