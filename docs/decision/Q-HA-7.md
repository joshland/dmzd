---
id: Q-HA-7
title: "A road-warrior client does not re-handshake with the new HA master: who restarts it?"
status: open
raised: 2026-10-31
decided:
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/08-vpn.md]
related: [Q-HA-6]
superseded_by:
---

# Q-HA-7: A road-warrior client does not re-handshake with the new HA master

## Question

After a VRRP failover the road-warrior tunnel does not come back until the old master returns. Should the product make the client reconnect (a client-side watchdog in
`dmz-client`, or server-initiated handshakes from the new master), or document it as a limit? Evidence: dmzd rig phase X, runs 36 to 42 (2026-10-31).

## Context

Run 42 (`rig-xrig-suite`, cli2 as road warrior of the sa pair through the WAN VIP, hosta stopped for 70 s): hostb holds the VIP and receives cli2's data (about 1 packet a
second each of 96 and 128 bytes, seen on hostb's WAN NIC), has the same key and peer, but sends nothing back; cli2's receive counter stays flat, and cli2 sends no handshake
initiation (148-byte packets: none in 70 s on its own NIC). cli2 recovers only when hosta returns (its handshake, 30 s later). The outage equals the time hosta is down in
every run (74 s). hostb cannot start the handshake: the road-warrior peers have no endpoint on it (`(none)`); the endpoint is learned from the client's handshake with hosta.
The site-to-site tunnel is not affected (both ends have endpoints; Q-HA-6). Why cli2's kernel does not retry after its 15 s timers is not explained by these captures.

## Options

- A: `dmz-client` installs a watchdog (systemd timer or `dmz-client` loop): when the latest handshake is older than N seconds and traffic is queued, bring the peer's
  endpoint and session down and up (`wg set ... peer ... endpoint`, or a rekey by a short-lived re-add). Client-side, no server changes; needs the client helper everywhere.
- B: the HA pair syncs the clients' last endpoints (the config sync of 1.6.0) and the new MASTER sends a handshake initiation to each; works for any WireGuard client,
  but endpoints change (NAT) and the sync lags.
- C: document it: clients reconnect when the old master returns, or the user restarts the tunnel; the rig phase marks the check as a known limit.

## Recommendation

A first (small, the client helper is ours), B later if clients other than `dmz-client` matter.

## Decision

Not decided.

## Actions

- [ ] Owner chooses an option.
- [ ] Rig phase X (tests/rig/suite_x.py): the road-warrior failover checks (X.HA.*.handshake-rw, X.HA.*.rw.outage) stay failing until this is decided; then make them pass or mark the limit.
