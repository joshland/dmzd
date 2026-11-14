---
id: Q-DHCP-2
title: "Remote (relayed) subnets: how does a DUT get a Kea subnet for a DHCP relay it has no interface on?"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [phase K relayed storm]
spec: [dhcp.md, config.md, validation.md, firewall.md]
related: [Q-FEAT-2, Q-DHCP-1]
superseded_by:
---

# Q-DHCP-2: Remote (relayed) subnets: how does a DUT get a Kea subnet for a DHCP relay it has no interface on?

## Question

The owner asked for a DHCP/DNS storm simulator that also drives relayed requests (fictional remote subnets `r001..rNNN`, giaddr `10.200.N.1`, through `dhcp-helper` or
an emulation of it). Kea answers a relayed packet only when its `giaddr` falls inside a configured `subnet4` (or shared network). dmzd cannot render one today. Which way
should the DUT get such subnets?

## Context

- R-DHCP-4 renders one `subnet4` per **served LAN zone**, from `lan[].address` and `dhcp.range`. R-DHCP-1 serves only LAN zones; `interfaces-config` lists only their interfaces.
  There is no key for a subnet that is not a zone (grep of `internal/config`, `internal/render`, `docs/spec` for relay, giaddr, remote subnet: only the "not built" row and
  R-DHCP-6's remark that the firewall admits "relayed requests").
- Q-FEAT-2 (decided 2026-10-27): "later tier, probably next". Q-DHCP-1 (decided) says subnet ids must be written so relayed subnets fit; R-DHCP-4's `id` is still the served
  position *k*, so that part is not done either.
- A relayed packet needs: a subnet with a pool, options and a stable id; Kea told to listen for unicast on the LAN interface (the raw socket receives it already; the reply
  goes by unicast routing to giaddr); a route on the DUT back to the relay's network; the input rule `udp dport 67` (R-DHCP-6, already there for zones with `dhcp`).
- Under HA the same subnets must exist on both nodes and replicate leases like the zone's.
- The storm tool and phase K (tests/rig/dhcpstorm.py, tests/rig/suite_k.py) ship both a broadcast storm (works today) and a relayed storm. The relayed one is a SKIP with
  this id until the DUT can serve it.

## Options

- **A. A schema 2 key `lan[].dhcp.relay_subnets`** (list of `{subnet, range, gateway?, options?}`; ids derived from the subnet per Q-DHCP-1; validated not to overlap any zone,
  address or route). Cost: new product behaviour in schema, validation, Kea rendering, goldens, HA zone sync (Q-HA-11), a route story; the real feature of Q-FEAT-2.
- **B. Harness only.** The rig patches `/etc/kea/kea-dhcp4.conf` after the apply (adds subnets, reloads Kea) and adds a route. No product change, no spec; but the next apply
  rewrites the file, `dmzctl doctor` may see drift, and the test then proves Kea and dnsdist but not dmzd's own model.
- **C. Broadcast storms only.** Drop the relayed mode from the rig; keep it in the tool for use against an external server.

## Recommendation

**A**, because relayed subnets are a stated goal (Q-DHCP-1, Q-FEAT-2) and a storm of relayed leases is the realistic load of a router with remote sites. Until the owner
decides, **C** is what runs (the broadcast storm); B is not built, because a hand-patched Kea file would test something dmzd does not produce.

## Decision

Owner, 2026-11-13: "q-dhcp-2: option a"

A schema 2 key `lan[].dhcp.relay_subnets` is built; the relayed storm in phase K runs once it lands.

## Actions

- [x] If A: spec rows in dhcp.md (R-DHCP-10 to R-DHCP-12), config.md (R-CFG-52), validation.md (R-VAL-442); schema 2 key; renderer; fixture testdata/relay-subnets (no reference golden changes, so no GOLDEN-CHANGES row); HA (both nodes render the same subnets); `RELAY_SUPPORTED` flipped in tests/rig/suite_k.py (1.36.0).
- Choices made while building (the spec was silent): `via` is a required key per entry (the route back is the relay's address on the zone's network); `gateway` is the router handed to clients (default the subnet's first address); the subnet id is the network address as a number; the route is a synthesized `routes:` entry of the zone.
