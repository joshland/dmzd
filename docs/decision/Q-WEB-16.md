---
id: Q-WEB-16
title: "The home page's next tabs: VPN, port ranges, DNS names, secrets, System and Node (hostname, time, WAN, VIPs)"
status: decided
raised: 2026-12-15
decided: 2026-12-15
decider: owner
blocks: []
spec: [spec/api.md, spec/security.md, spec/time.md, spec/config.md]
related: [Q-WEB-14, Q-WEB-15, Q-SEC-4, Q-SEC-8, Q-CFG-14]
superseded_by:
kind:
---

# Q-WEB-16: The home page's next tabs

Decision: A web admin role writes secrets and edits WAN and VIPs (VIPs on both nodes); apply users edit hostname; time.tz from the page; rsc.io/qr for VPN.

## Question

Owner (2026-12-15), verbatim: "- We need a VPN dialog; - we need to handle port-ranges;  Local Names is probably DNS names?;  Dynamic DNS - what about this?  I how does ht user add secrtes?; We should have system administration thing, for hostname, time and date, updating time servers;"

Owner (2026-12-15), verbatim: "We should have a host/node.yml control dialog. Even if we don't allow editting.  It should have some interface information.  At the very least, we should allow editting of the WAN side, We need to allow editting VIPs."

## Context

- Port ranges: `firewall.port_forwards[].port` already takes `"lo-hi"` (validate.ForwardPorts); the page did not say so.
- Local Names is `dns.overrides`: DNS names the box answers itself.
- Secrets: a web user's role is `apply` or `read`, never `admin` (R-SEC-52); `PUT /v1/secrets` needs `admin` (Q-SEC-4). Q-WEB-14 point 3 promised typed secrets through that path without saying who may write them.
- VPN: Q-WEB-14 point 3 decided that the box generates a phone's keys and shows them once as a file and a QR code. Go's standard library has no QR encoder.
- System: `hostname` (node.yml) and `time.servers` (dmzd.yml) are keys; dmzd does not manage the time zone. Only root on the box may have node.yml rewritten (R-CFG-60).
- Node: the WAN keys and `ha.vip` are in node.yml, one per node; the pair sync carries only dmzd.yml sections, so a VIP edit on one node does not reach the other.

## Options and answers

Asked in the session as choices, each with a recommendation; the owner's picks:

1. Who may type a secret into the page: **a new web admin role** (not the recommendation, which was apply users for the page's own keys; CLI only was the third).
2. The QR code: **rsc.io/qr** (recommended), a dependency with its reason in DEPS.md.
3. The hostname from the page: **yes, apply users**.
4. Time: **the time zone and the servers** (recommended): show the box's time and whether it is synchronised, edit `time.servers`, a new key `time.timezone` that dmzd applies; no setting the clock by hand. Correction after the answer: the time zone already exists as `time.tz` (R-TIME-17, Q-HA-55: every program gets `TZ`, `/etc/localtime` is left alone, by the owner's earlier word), so the System tab edits `time.tz` and no new key is made.
5. Who edits the WAN and the VIPs: **web admin only** (recommended); apply users see the Node dialog read-only.
6. A VIP edit on a pair: **both nodes at once** (recommended): planned on this node and on the peer over the peer API, applied under one rollback window, refused when the peer cannot be reached.

## Decision

As the answers above. In plain words:

- A third web role, `admin` (R-SEC-52 amended): its session has scope `admin`, so it may write secrets (`PUT /v1/secrets`, write-only, never echoed) and edit node keys. `dmzctl web user add NAME --role admin`.
- The page: port forwards take a range; the tab Local names becomes DNS names; the Dynamic DNS tab offers the key to an admin user.
- A System tab: hostname (apply users and up; the API may write node.yml for this key), `time.servers`, `time.tz` (R-TIME-17), the box's time and its sync state.
- A Node tab: this node's interfaces (name, MAC, state, addresses, zone) read-only for everyone; the WAN section and the VIPs editable by admin users; a VIP edit on a pair goes to both nodes.
- A VPN tab: WireGuard remote-access peers; a new phone's keys made by the box, shown once as a .conf file and a QR code (rsc.io/qr), never stored in the page.

## Actions

- [x] Port ranges and the DNS names tab (d5f2ccc5).
- [x] R-SEC-52 amended: the admin web role; secrets from the page (43dbf5fa).
- [x] Spec and build: the System tab, `time.tz` (R-API-28).
- [x] Spec and build: the Node tab, interfaces, WAN and VIPs, both nodes of a pair (R-API-29, R-API-30; not yet run on a rig pair).
- [x] Spec and build: the VPN tab, DEPS.md for rsc.io/qr (R-API-31).
