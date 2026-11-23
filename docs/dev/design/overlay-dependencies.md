# The HA overlay: what depends on it, and what happens when it fails

Requested by the owner (2026-11-09, Q-HA-14): "we need clear understanding of th e overlay dependent pieces and how to deal with it failing". This page lists the facts (from docs/spec/shared-wan-lease.md R-SW-36 to 39, docs/spec/ha.md and the code) and puts a proposal beside each piece. Proposals are marked; nothing here is decided until the owner says so.

## What the overlay is

`wgha0`, a WireGuard interface between the two pinned nodes, carried over IPv6 link-local on the HA link (UDP 51910). Inner addresses are fixed by role (a /48 ULA derived from the vrid; the primary is `::1`, the secondary `::2`). It exists only in `ha.link.mode: linklocal` a pair key and a matching pin (R-SW-39). Its endpoint is set by `wg set` at apply and by `dmz-ha-overlay-endpoint.service` at boot, because networkd cannot resolve a scoped link-local endpoint.

## What does NOT depend on it (by design)

| Piece | Transport | Why |
|---|---|---|
| VRRP | keepalived, v4 on the HA link | keepalived refuses an IPv4 VIP over a link-local transport |
| The liveness heartbeat | native UDP 7946 on every path (R-SW-36) | liveness must not depend on a layer that can fail on its own |
| conntrackd state sync | native, on the HA link | as above |

The rule behind this column: **the decision who is active never waits for the overlay.**

## What is meant to depend on it (Q-HA-14 and R-SW-39's gap)

| Piece | Today | Wanted (Q-HA-14) | Failure when the overlay is down |
|---|---|---|---|
| Kea hot-standby peer URL | zoned link-local address; the pair needs the same interface name on both nodes (R-SW-40) | the inner address | see below |
| The API peer address (config sync, tunnel-key sync, sealed exchange, pair-facts, drift and sync alarms) | the HA address `ha.peer` over the HA link, token authenticated, pinned | the inner address | sync stops; the failing-sync alarm (AL-HA-16) fires; nothing on the data path changes |
| Admin overlay (`admin:`, `dmzd serve`) | a different overlay, for operators | unchanged | not part of the HA pair |

## How a dependent piece shall fail (proposal)

1. **A dependent piece treats "overlay down" as "peer unreachable", never as "peer dead".** Only the native heartbeat says the peer is dead (R-SW-9, R-SW-36).
2. **Sync-class pieces** (config, tunnel keys, secrets): retry with back-off, raise AL-HA-16 after the existing threshold, and carry on with the last good state. A key sealed to the peer is held until the path is back (R-HA-24). No role change.
3. **Kea** is the dangerous one. Hot standby decides "partner down" from its own HA heartbeat over the peer URL. If the overlay is down while both nodes are alive, the standby sees a dead partner and starts answering: two servers with diverging leases. Options: (a) keep Kea's partner-down detection but make the standby's takeover conditional on the guard's verdict (a node that hears the peer on any native path does not take over: Kea `ha-maintenance` or its `max-unacked-clients`/`auto-failover` settings driven by the guard); (b) keep the zoned link-local URL as the fall-back URL when the overlay is down (Kea supports one URL, so a small supervisor would swap it and reload); (c) accept the double-serving window, since leases are keyed on the client and the standby's pool would be the same range (not safe with different reservations). Recommendation: (a). It needs a rig test that cuts only UDP 51910 and asserts one DHCP server answers.
4. **No dependent piece may be started while the overlay is not `pinned`** (R-SW-38 already gates the key-bearing state), and each reports `overlay: down, since <time>` in `dmzctl ha status`, so an operator sees the cause.
5. **A test per piece**: cut only 51910 on the rig (phase L8) and show for each dependent piece: its alarm, its retry, and that the data path and the active role did not move.

## Questions for the owner (in Q-HA-14)

- Kea: option (a), (b) or (c) above?
- Is a pair allowed to run with `overlay: false` and the zoned URL (today's behaviour, same interface name on both nodes)? Decided 2026-11-12 (Q-HA-14): no; `overlay: false` is removed and a config that sets `ha.link.overlay` is refused.
