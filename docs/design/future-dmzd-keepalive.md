# Future architecture: dmzd-keepalive (a replacement for keepalived)

Status: a direction, not a plan and not built. Owner, 2026-11-03: keepalived stays for now; "eventually, keepalived should be replaced by something better tailored to our
requirements". Related: Q-HA-9 (LL transport), Q-LEASE-1 to 6 and R-SW-23 to R-SW-33 (the lease), Q-HA-1 and Q-HA-4 (preempt, the standby's path), Q-FEAT-4 (overlay).

## Why keepalived falls short

- **One address family per instance.** The VRRP advert transport must match the VIP family (RFC 5798); our VIPs are v4, so a link-local IPv6 transport cannot protect
  them. keepalived forces a v4 transport on the HA link.
- **One path.** A VRRP instance listens on one interface. We want the heartbeat on every interface and path, seen separately (R-SW-24).
- **No lease, no fencing, no witness.** The 1 s lease with a 200 ms renewal (Q-LEASE-3) and self-fencing (R-SW-23 to R-SW-33) sit beside it as the guard, a second state
  machine that keepalived does not know about (`track_file`, FAULT until the guard releases it).
- **Configured, not derived.** vrid, priorities and the unicast peers are rendered text; the daemon cannot change them without a reload.
- **A scripts interface, not an API.** The notify script drives conntrackd, IPv6 and BIRD from the shell.

## Shape

- A module of dmzd (`ha.engine: keepalived | dmzd`; default `keepalived` until the replacement is proven on the rig).
- One election and the lease in one state machine (the guard's, extended), driven by signed UDP heartbeats on every configured path: native LL per interface (Q-HA-9
  layer 1), plus the LAN and the witness where present. Verdicts per path, not one aggregate.
- Moves VIPs through netlink and announces them (gratuitous ARP and unsolicited NA), sets the sysctls it needs (Q-CFG-4), and drives conntrackd and BIRD directly.
- The WAN-MAC and DHCP lease takeover (11.x) become steps of the same machine.
- Status in the daemon's API (the platform spec's `Status`), alerts through the alert engine (docs/spec/alerts.md).

## Prerequisites

1. Q-HA-9 built: LL heartbeats and the pairing step (Q-HA-10).
2. The lease and self-fencing of 11.14 built and rig-tested with keepalived.
3. A rig phase set that fails over by pulling each path in turn (the manual and violent failover phases are the base).

## Migration

Both engines render from the same typed model; `keepalived` stays the default. A pair switches by config. No pair is switched without a rig run of the failover phases
on the new engine, and the old engine stays available for a release after the default changes.

## Open

Pre-emption and failback semantics (Q-HA-1: the formula's `delay`, `manual` and `window`); whether the witness (Q-LEASE-2) lands before or with this; the wire format and
its signing (mutual TLS of the API or a per-pair key); behaviour during a package upgrade that restarts the daemon.
