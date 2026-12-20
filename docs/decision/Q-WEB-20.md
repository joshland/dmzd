---
id: Q-WEB-20
title: "Zones on the page, and a VPN tab of Remote Access and Sites"
status: open
raised: 2026-12-18
decided:
decider: owner
blocks: []
spec: [spec/api.md, spec/vpn.md, spec/firewall.md]
related: [Q-WEB-15, Q-WEB-16, Q-WEB-17, Q-WEB-19]
superseded_by:
kind:
---

# Q-WEB-20: Zones on the page, and a VPN tab of Remote Access and Sites

Decision: Not decided. Points 1 and 2 are answered (Zones everywhere; Remote Access); point 3, how a tunnel gets a zone policy, is open.

## Question

Owner (2026-12-18), verbatim: "I think we should name it Between Zones or Zones. We also want to discuss workflow for site2site vs RoadWarriors. We want to lean into the Bento theme, but we might need to chagne the VPN tab.  Perhaps it should be a VPN overview with clickable boxes that will take you into RoadWarrior and Site to Site?  Ideas?"

Owner (2026-12-18), verbatim: "additionally, we want a new ui-next branchf ro all of this work"

## Context

- The tab "Between networks" edits `firewall.zones` (R-FW-24); what no rule matches is `firewall.between_zones` (R-FW-25, default deny), which the page does not show. The Overview's tiles "Networks" and "Traffic by network" are per zone as well.
- The VPN tab (R-API-31, R-API-32, R-API-33) is four sections on one page: the WireGuard devices, adding a device, the sites, adding a site. It shows no tunnel state: dmzd reads WireGuard handshake ages for its alerts (`internal/alerts/rules.go`), but no API returns them.
- A tunnel's traffic is decided by its policy (R-VPN-16 to R-VPN-20): `permit`/`deny` to `lan` (every LAN), `internet`, a tunnel name or a CIDR. A policy cannot name one LAN zone, and `firewall.zones` cannot name a tunnel.

## Options and answers

Proposed in the session: the VPN tab becomes a hub of tiles (Remote Access: devices, connected now, add a device; Sites: sites, up or down, add a site; keys and tunnels for an administrator), each opening its own view (`#vpn/remote`, `#vpn/sites`). Remote Access: name, QR code and file, then a line that turns green at the device's first handshake; a card per device (address, last seen, bytes, revoke). Sites: a short wizard (kind, the other end, what may cross and which way, review, apply, what the other end must set up, then wait for the tunnel to come up); a card per site. Underneath, a read endpoint with each peer's last handshake and bytes and each IPsec SA's state.

1. **The Overview's tiles**: rename them to zones as well, or keep "Networks"?
   Owner (2026-12-18), verbatim: "Rename them to keep consistency."
2. **The name of the road-warrior view**: "Road warriors", "Remote access" or "Phones & laptops"?
   Owner (2026-12-18), verbatim: "\"Remote Access\""
3. **Tunnels as zones**: should a VPN tunnel be a zone in the zone rules, so what may cross is set in one place?
   Owner (2026-12-18), verbatim: "Tunnels should have zone policies."

### Point 3: how a tunnel gets a zone policy (open)

- **A. The page only.** The Zones tab lists tunnels beside the LAN zones and writes each tunnel's existing policy; a LAN zone becomes its networks as CIDR targets. No change to the configuration or the goldens; but the policy holds CIDRs, so a zone's networks changing later does not follow, and the page must read CIDRs back into zones.
- **B. `firewall.zones` takes tunnel names.** `{from: wgr0, to: iot, action: allow}` is rendered into the tunnel's policy chains. One table in the configuration; but two ways to say the same thing (the zone rule and the tunnel's own policy), and an order between them to define.
- **C. A policy target names a LAN zone** (`permit zone:iot`, `from: zone:iot`), beside `lan`, `internet`, a tunnel and a CIDR. The tunnel's policy stays the one place its traffic is decided (R-VPN-16); the page shows every rule, LAN and tunnel, in one "Between zones" table and writes LAN rules to `firewall.zones` and tunnel rules to the tunnel's policy. A new target kind in the validator, the renderer, `dmzctl vpn explain` and a golden.

- **D. A tunnel is an interface with its own list** (proposed by the UI developer's session, issue dmzd #6, 2026-12-19, after Q-FW-21). As
  `dmzctl fw rules` shows the WAN, each zone and each uplink (R-FW-57), each tunnel gets a list: its policy (R-VPN-16 to R-VPN-20) shown as
  preset rows, and user rules (R-FW-52) that name the tunnel as their `interface`, rendered into the tunnel's namespace chains before its policy.
  One vocabulary with Q-FW-21 (no `zone:` target), anchored on interfaces as the owner asked for the rule model; the page's "Between zones" view
  becomes the per-interface lists. Cost: the rule renderer gains a second place (a tunnel's namespace ruleset), `fw rules`, the API lists,
  `vpn explain` and the migration learn tunnels, a golden per tunnel kind; a later phase of Q-FW-21, after M-C, where C is a smaller change now.

## Recommendation

C: it keeps one enforcement path per tunnel, names zones rather than copying their networks, and gives the page the single table the owner asked for.
Since Q-FW-21 (2026-12-19) D is the consistent end state (one rule model, anchored on interfaces); C remains the smaller step if tunnels must
have zone policies before the rule model reaches the tunnels' namespaces. The sense-parity session recommends D as the direction, built after
M-C, and the page showing a tunnel's policy read only until then. Build points 1 and 2 first (page only), then the status endpoint, then the VPN hub; point 3 after its answer.

## Decision

Points 1 and 2: as quoted above. Point 3: not decided.

## Actions

- [ ] Rename "Between networks" to Zones (heading "Between zones"), show `firewall.between_zones`, rename the Overview's tiles; R-API-37 and its tests (branch `ui-next`).
- [ ] A read endpoint for tunnel state (WireGuard handshake and bytes per peer, IPsec SA state), with a requirement and a test.
- [ ] The VPN hub, Remote Access and Sites views (R-API-31, R-API-32, R-API-33 amended).
- [ ] Point 3, after the owner's answer.
