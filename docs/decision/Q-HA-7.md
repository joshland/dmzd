---
id: Q-HA-7
title: "A road-warrior client does not re-handshake with the new HA master: who restarts it?"
status: decided
raised: 2026-10-31
decided: 2026-10-31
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

Owner (2026-10-31), verbatim: "Q-HA-7: option A seems best.  If we have more defects in real-world testing, we can triage it"

Option A: a client-side watchdog in `dmz-client` (`dmz-client watch [tunnel] [--threshold 25] [--interval 5] [--cooldown N]`, 1.12.2). When the latest handshake is older than the threshold, the client sent data since the last look and received nothing, the peer is removed and added back with the same endpoint, allowed IPs, keepalive and preshared key; removing a peer destroys its keypairs, so the next packet must start a handshake with whoever answers the VIP now. Rate limited by the cooldown, logged. A template unit `dmz-client-watch@.service` (Arch package) runs it per tunnel, off until enabled. Option B (server-initiated handshakes) is not done; further defects found in real-world use are triaged then, as the owner said. A one-way flow (data out, never answered) also triggers a restart every cooldown; that costs one handshake.

## Actions

- [x] `dmz-client watch` and its unit tests (internal/ctl/clientcmd/watch.go, req_ha_test.go).
- [x] Packaging: `dmz-client-watch@.service` in the Arch package.
- [x] docs/dev/DEVIATIONS.md row (a new dmz-client behaviour).
- [x] Rig phase X: cli2 runs the watchdog; the road-warrior outage limit is the failover limit plus threshold + 10 s (suite_x.py RW_EXTRA).
- [x] Rig run to confirm X.HA.*.handshake-rw and X.HA.*.rw.outage now pass: run 44 (2026-10-31, 1.12.3), all 14 jobs green, 140 checks, 0 failed.

## Run 43 (2026-10-31, after the watchdog, 1.12.2)

Soft failover: X.HA.soft.* pass (longest road-warrior outage 21 s, limit 55 s; the watchdog reset the peer once). Hard failover: X.HA.hard.handshake-rw and
rw.outage fail (one 74 s outage, no watchdog action). Evidence from cli2's counters: its endpoint for the peer is `10.77.9.160:51820`, hosta's own address, not the VIP
`10.77.9.170`, and its receive counter keeps growing during the outage (the rig's `kick` ping of the tunnel address is answered by hosta), so "sent and heard nothing" never holds.

Cause (from the logs; not yet proven by a fix): WireGuard follows the source address of the last valid packet. When hosta started a handshake itself it used its own
address as the source, and cli2 roamed to it; from then on the client talks to hosta directly and never to the VIP, so it does not follow the failover.

- [x] Watchdog: pin the peer's endpoint to the configured VIP endpoint (from the client's config) whenever the observed endpoint differs, and use the configured endpoint
  (not the roamed one) when it resets a peer. `wg set <if> peer <key> endpoint <VIP:port>` does not need a handshake. Test the decision logic with an injected endpoint.
- [x] Rig: the `kick` prober pings a LAN host behind the pair (RES['A']) instead of the tunnel address, so a dead path is silent (suite_x.py).
- [ ] Rig run to confirm X.HA.hard.* now pass (needs a push and a dispatch).

## Run 44 (2026-10-31, 1.12.3): green

`rig-xrig-suite` run 44: 14 of 14 jobs, 140 checks passed, none failed. Longest road-warrior outage 16 s in both failovers (limits 55 s and 65 s); the site tunnel 1 s.
The watchdog's own log shows it working: four resets after 51 to 70 s of silence, and nine times "the endpoint moved to 10.77.9.160 / .161, pinned back to the configured
10.77.9.170". So the servers do answer from their own addresses, and the client keeps pulling the endpoint back to the VIP.

Follow-ups (not blocking, to triage with real-world findings, as the owner said):
- [ ] The cause stays on the server: replies and the server's own handshakes leave from the node's address, not the VIP. A server-side fix (a source address pinned to the
  VIP for the road-warrior port, for example by policy routing or the sticky source) would help clients that are not `dmz-client`. Raise it if a real-world client needs it.
- [ ] Rig: the watchdog journal printed in phase X includes entries of earlier runs (the unit name is reused); print it `--since` the unit's start.
