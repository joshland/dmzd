---
id: Q-NET-11
title: "dmzctl ifconfig sets addresses on any interface, not only on the NICs a role holds"
status: decided
raised: 2026-12-18
decided: 2026-12-18
decider: owner
blocks: []
spec: [docs/spec/cli.md, docs/spec/network.md, docs/spec/firewall.md, docs/spec/config.md]
related: [Q-WEB-13, Q-NET-9, Q-FW-21, Q-LINK-6]
superseded_by:
kind:
---

# Q-NET-11: dmzctl ifconfig sets addresses on any interface, not only on the NICs a role holds

Decision: A: a plain interface in node.yml set by `dmzctl ifconfig set`; the apply renders its .network; the firewall drops it until a rule names it.

## Question

Owner (2026-12-18), verbatim: "we have dmzctl ifconfig which is nice.  It should be able to set addresses in systemd-network format on any
interface, not just ones taken over by dmzctl." Today `dmzctl ifconfig` (R-CLI-116) shows every NIC and adopts or takes over a NIC into a
role (wan, a LAN zone, ha); a NIC no role holds is `free` and gets only the `05-dmz-unused-*.network` file (R-NET-13), with no address.
What does an address on such a NIC mean to the rest of dmzd?

## Context

The file itself is easy: a `.network` with `[Match]`, `[Network] Address=`, `Gateway=`, `DNS=` (and `[Route]`), rendered by the apply like
every other networkd file (R-NET-1). The questions are around it:

- **Where it lives.** Rendered output comes from the typed model, so the address goes into the document (a per-node `interfaces:` list in
  node.yml), not into a file dmzctl writes by hand. `ifconfig` edits node.yml and runs the apply with its confirm window (R-APPLY-52).
- **The firewall.** The input chain is `policy drop` and names only known interfaces, so an address on a free NIC is unreachable and nothing is
  forwarded through it. Q-FW-21 answer 3 ("keep the UI anchored into the interfaces") says every interface the firewall knows is named.
- **Overlap with endpoints.** Q-NET-9 (`endpoint[]`, R-NET-14, planned) is a management or services address: never forwarded, its own policy
  route, admitted by the hold. Many "an address on a spare port" cases are endpoints.

## Options

- A. **A plain interface kind**: `interfaces: [{name, match, address, gateway?, routes?}]` in node.yml. The box has the address; the firewall
  drops everything to and through it until a Q-FW-21 rule names the interface. `ifconfig set DEV address CIDR` and `ifconfig unset DEV`.
- B. **Only roles**: `ifconfig set` on a free NIC offers what it can become: a LAN zone (`iface add`), an endpoint (Q-NET-9), or nothing.
- C. A, and the free NIC's address is also reachable from its own network for ssh and the API (as an endpoint is), without a zone.

## Recommendation

A, with the endpoint as the path when the address is for management (`ifconfig set` asks which). It keeps every address in the model, every
interface named in the firewall, and nothing reachable by accident; Q-FW-21 rules make it useful.

## Decision

Owner (2026-12-18), verbatim: "you can proceed with multi-wan.  dmzctl ifconfig set is fine as you reocmmend. Takeover will migrate us to systemd-networkd, which is a suitable step, and if they are running network manager, they can cofnigure the machine prior to operations already."

Option A as recommended. The address lives in node.yml and the apply writes the `.network` file (the takeover already moves the box to systemd-networkd); `dmzctl ifconfig set DEV address CIDR` and `unset` edit it with the confirm window. A box still on NetworkManager is configured by its admin before dmzd operates it; dmzd does not manage NetworkManager (R-NET-11 still refuses it at apply).

## Actions

- [x] Owner chose (2026-12-18): A.
- [ ] Spec: config.md (the key), network.md (the file), cli.md (R-CLI-116 `set`, `unset`), firewall.md (the interface in the drop rules).
