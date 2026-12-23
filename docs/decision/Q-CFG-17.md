---
id: Q-CFG-17
title: "links: belongs in node.yml, not dmzd.yml"
status: decided
raised: 2026-12-23
decided: 2026-12-23
decider: owner
blocks: []
spec: [config.md R-CFG-58]
related: [Q-CFG-11, Q-CFG-14, Q-CFG-16]
issues: []
superseded_by:
kind:
---

# Q-CFG-17: links: belongs in node.yml, not dmzd.yml

Decision: links is a node key in node.yml; a legacy links in dmzd.yml is still read and moves to node.yml at the next write.

## Question

`links:` (the declared ethernet, VLAN, bond and bridge devices, R-LINK) went to dmzd.yml when the configuration was split into two files (R-CFG-58), only because it was not in the list of node keys (`internal/config/split.go`). Should it be in node.yml?

## Context

A link is as specific to one node as `wan`, `lan`, `interfaces` and `ha`, which name it. Found in the field on 2026-12-23: the primary being rebuilt has its WAN, LAN and HA link as VLANs on one passthrough NIC, while its peer has three separate NICs. The configuration sync does not copy `links` (it copies firewall, vpn, dns, monitor, performance, time and each zone's dhcp, R-HA-18), but a dmzd.yml copied between the two nodes by hand would carry the other node's devices.

## Options

- A: `links` is a node key. A dmzd.yml that still has one, written before this change, is read and warned about, and the next write of the configuration moves it to node.yml.
- B: keep it in dmzd.yml.

## Decision

Owner (2026-12-23), verbatim: "I think that we need to move links to node.yml - is there a reason to keep it in dmzd.yml?" and "yes, we need to migrate links to node.yml"

A. `links` joins the node keys of R-CFG-58. While node.yml has no `links`, a `links` in dmzd.yml is merged with a warning. Any write of the configuration moves it to node.yml, and that move does not need the node permission of R-CFG-60, because nothing in it changes. A `links` in both files is refused, as for any other key. From the network, `links` is now a node key: only root on the box changes it (R-CFG-60, Q-WEB-16).

## Actions

- [ ] R-CFG-58 and R-CFG-60 updated; config.Split, Merge and WriteFile with tests; 2.5.31.
