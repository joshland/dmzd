---
id: Q-HA-17
title: "Authenticate Kea HA and conntrackd on the HA link (re-open SR-008)?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-7 (docs/dev/REMEDIATION_PLAN.md)]
spec: [security.md, ha.md, dhcp.md]
related: [Q-HA-14, Q-HA-9, Q-FEAT-4]
superseded_by:
---

# Q-HA-17: Authenticate Kea HA and conntrackd on the HA link (re-open SR-008)?

## Question

security.md section 5 records the SR-008 parts "MAC pinning, Kea HA basic-auth, WireGuard on the HA link" as "decided not to do". The `wgha0` link-local
overlay now exists (Q-HA-9, 1.20.0). Does that acceptance still hold (review item S-7)?

## Context

- Kea HA talks plain HTTP to the peer on tcp 8000 with no authentication (golden `kea-dhcp4.conf`, the `high-availability` peers). conntrackd syncs
  on udp 3780, also unauthenticated.
- R-SEC-8 limits both to the HA interface and the peer address. It also says the HA link "shall be a direct cable or a VLAN nothing else uses", but that is
  documented, not enforced.
- A rogue node on the HA link (threat e in security.md) that spoofs the peer address can send Kea HA commands and lease updates, and inject conntrack entries.
- Q-HA-14 is already asking which addresses the Kea peer URL uses and how each overlay-dependent piece fails. This question is about authentication, and its
  answer has to fit with Q-HA-14's.

## Options

- A. **Both onto the overlay.** Kea HA URLs and conntrackd use the `wgha0` (or admin overlay) addresses, so WireGuard authenticates them. Failure behaviour when
  the overlay is down follows Q-HA-14's answer.
- B. **Kea basic auth (or TLS) on the HA link; conntrackd stays.** The credential is a pair secret, sealed as in Q-HA-13 and rotated as in Q-HA-15. Closes the
  Kea part only.
- C. **Keep the acceptance** and enforce the dedicated link instead: validation refuses an HA interface that carries any other zone or address.

## Recommendation

A, decided together with Q-HA-14. The overlay was built to carry the pair's control traffic, and it authenticates everything that moves onto it. B leaves
conntrackd, which can inject state into the firewall, open. C depends on cabling the box cannot see.

## Decision

Owner (2026-11-10), verbatim: "q-ha-17: my preference is option A does it create risk?"

The owner asked for the risks of A; they are below. Then the owner decided (2026-11-10), verbatim: "I think that the classic VIP pair shold have the wireguard overlay.  That would unify our model and protect from unauthenticated sources."

**Decided: A, with the overlay in every HA pair.**
- Every HA pair has the WireGuard overlay, whatever its link mode: classic VIP pairs on configured HA addresses as well as link-local pairs. There is one model.
- Kea HA and conntrackd run on the overlay's inner addresses in every pair. Their native ports (tcp 8000, udp 3780) close on the HA link.
- The basic-auth fall-back of the amended A below is dropped: no pair is left without an overlay.
- VRRP and the liveness heartbeat stay native, so who is active never waits for the overlay.
- With the overlay down, the guard (Q-HA-18) keeps the standby's Kea from taking over while it still hears the peer on a native path. Kea and conntrackd report `overlay: down` and raise an alarm.

**What this implies, to settle in the spec work (S-7 in docs/dev/REMEDIATION_PLAN.md):**
1. **Transport in classic pairs.** `ha0` has `LinkLocalAddressing=no` today (golden `gateway-ha-vpn`). Proposed: the overlay's WireGuard endpoint is the peer's configured HA address, which needs no endpoint service. Pairing frames run over the same HA link, either with IPv6 link-local enabled on the HA interface only (R-SW-37's pattern) or over UDP on the HA address.
2. **Pairing becomes part of every HA setup.** Classic pairs gain `dmzctl ha pair` (R-SW-38) and a pin. Bootstrap and HA-SETUP.md change accordingly. Until a pair is paired, Kea HA and state sync do not run, and the status says so.
3. **Upgrading an existing classic pair.** Its nodes have no pair key and no pin. The release that brings this needs a migration step (pair once, then the overlay comes up), a minor version bump, and the mixed-version rule of Q-HA-19.
4. **`overlay: false`.** Whether it survives at all is Q-HA-14's remaining question. Proposed there: refused for HA pairs after a deprecation release, because an opted-out pair would bring the unauthenticated ports back.

The text below is the risk analysis given before the decision.

### The risks of A

Facts behind them: golden `gateway-ha-vpn` (Kea `heartbeat-delay` 3000, `max-response-delay` 10000, `max-unacked-clients` 5, peer URLs
`http://192.168.255.x:8000/`; conntrackd unicast UDP on `ha0`) and docs/dev/design/overlay-dependencies.md.

1. **Not every pair has an overlay.** `wgha0` exists only with `ha.link.mode: linklocal`, `overlay` not false, a pair key and a matching pin (R-SW-39). A VIP pair
   on classic HA addresses (as in the golden above) has nothing to move onto. A alone leaves those pairs as they are today, so A needs a fall-back for them.
2. **Overlay down while both nodes are alive: Kea.** Kea goes to `communication-interrupted`. With `max-unacked-clients: 5` the standby takes over only when it
   sees clients going unanswered, so while the primary still answers it does **not** double-serve. That is the main fear in Q-HA-14, and it is mostly covered by
   today's setting. What is lost is lease replication for the length of the outage: a failover inside that window starts from a standby whose lease database is
   behind. Clients mostly renew the same address, but a conflict is possible. Kea resyncs when the link comes back. Severity: low to medium, and only if the
   overlay outage and a failover coincide.
3. **Overlay down while both nodes are alive: conntrackd.** Sync stops, so a failover inside the window drops established connections (new ones work). This
   costs availability, not safety: no split-brain, no wrong forwarding.
4. **The rule "the decision who is active never waits for the overlay" stays.** VRRP and the liveness heartbeat stay native (overlay-dependencies.md); only Kea and
   conntrackd move. No role change can be caused by the overlay. conntrackd is listed as native in that doc today; its reason is about liveness, which
   conntrackd is not, so the doc's table is amended rather than broken.
5. **One more dependency in the chain.** Kea and conntrackd now depend on the pair key, the pin and the endpoint service at boot
   (`dmz-ha-overlay-endpoint.service`). Before pairing, and after a pin reset, there is no Kea HA and no state sync. Bootstrap, re-pairing and key rotation
   (Q-HA-15) must say so and the status must show it.
6. **Things that are not risks.** Kea HA over an IPv6 inner address is supported. conntrackd already uses unicast UDP, which WireGuard carries (it carries no
   multicast). The traffic is small, so the WireGuard MTU and CPU do not matter. The firewall rules for 8000 and 3780 move from the HA interface to `wgha0`,
   and the native ports on the HA link close. That is the security gain.

### Proposed before the decision: A, amended (superseded by the decision above)

- Where the overlay exists: Kea HA and conntrackd run on the inner addresses; the HA-link rules for tcp 8000 and udp 3780 are removed.
- Where it does not (classic VIP pairs, `overlay: false`): Kea HA uses basic auth with a pair secret (sealed as in Q-HA-13, rotated as in Q-HA-15); conntrackd
  stays native, an accepted limit written in security.md section 5.
- Overlay down: Kea and conntrackd report `overlay: down` in `dmzctl ha status` and raise an alarm. Under Q-HA-18 the guard holds the standby's Kea in
  maintenance while it still hears the peer on any native path (overlay-dependencies.md option (a)), so the standby cannot take over on an overlay failure alone.
- Rig: cut only UDP 51910 (phase L8). Assert that exactly one DHCP server answers, that the role does not move and that the alarm fires; then fail over inside
  the cut and record what is lost.

This fits with Q-HA-14: it answers that record's Kea question with (a), and keeps `overlay: false` as the documented fall-back.

## Actions

- [x] The owner decides (A, with the overlay in every HA pair, 2026-11-10).
- [ ] Spec: the overlay requirement (R-SW-39) extended to every HA pair; R-SW-38 pairing for classic pairs; the transport of point 1.
- [ ] docs/dev/design/overlay-dependencies.md: conntrackd and Kea move to the "depends on it" table.
- [ ] security.md section 5: the SR-008 row updated; R-SEC-8 amended.
- [ ] Kea, conntrackd, nftables and networkd golden changes for every HA example; a DEVIATIONS row.
- [ ] HA-SETUP.md and BOOTSTRAP.md: pairing in every HA setup; the upgrade step for existing classic pairs.
- [ ] Rig: the HA failover and lease-sync blocks with the overlay up and down.
