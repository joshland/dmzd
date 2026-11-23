---
id: Q-HA-9
title: "IPv6 link-local as the transport layer of a shared-ha pair"
status: decided
raised: 2026-11-03
decided: 2026-11-03
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/03-network.md, formula:docs/spec/05-dhcp.md, formula:docs/spec/11-shared-wan.md]
related: [Q-FEAT-4, Q-HA-3, Q-HA-10, Q-CFG-4, Q-LEASE-1, Q-LEASE-6]
superseded_by:
---

# Q-HA-9: IPv6 link-local as the transport layer of a shared-ha pair

## Question

The owner's proposal (2026-11-03): for the shared-ha configuration the nodes should talk over IPv6 link-local (LL) addresses: (1) bootstrap, connection and local peer
detection; (2) ideally conntrack and the other sync over LL; (3) the WireGuard tunnel between the nodes across the LL connection. The primary motivation: heartbeats on
every interface, regardless of its configuration, without touching routing on v6 or v4. Zero-config addressing is a welcome side effect.

## Context

Today the pair uses a configured IPv4 address pair on the HA link (`ha.interface.address`, `ha.peer`, a /30 or larger) for VRRP (unicast), conntrackd, the Kea HA API
and the guard's signed HTTP; ICMP on the HA link and on `peer_lan` is the heartbeat (spec 10-ha, the former platform spec). The admin overlay (Q-FEAT-4, S1 of
docs/dev/design/overlay-api-v2.md) runs WireGuard between the nodes over a configured path (`ha` or `lan`) and already holds that "VRRP, conntrackd, heartbeat and lease
stay native": the lease and the heartbeat must see each physical path separately (R-SW-24), and a WireGuard handshake retry (about 5 s) is longer than the lease `L` (1 s).

## Layers (the answer to "inner or outer")

1. **Native LL: discovery and the heartbeat.** A hello and the heartbeat (signed UDP or ICMPv6) run on LL, per interface (the HA link, and any LAN or VLAN link the admin
   lists). No configured address, no route, so nothing changes in routing. They stay outside any tunnel, so a failed path is visible as that path.
2. **WireGuard over LL: the outer layer of the overlay.** The WireGuard endpoint of the peer is `[fe80::…%ha0]:port`. This is the encrypted, authenticated channel for
   the API, configuration and key sync, and the state that is not time-critical.
3. **Inner addresses: fixed ULA addresses derived by role, inside the tunnel.** Daemons that cannot use a zoned LL address (Kea's HA peer URL is likely one) use these
   ordinary global-scope addresses on the overlay interface. This is the "inner" side; the LL stays "outer".

VRRP stays native and keeps keepalived (see Decision): its advert transport has to match the VIP family, and our VIPs are v4, so it keeps a v4 transport on the HA link
(a configured address or an IPv4 link-local 169.254/16 chosen by dmzd) until dmzd-keepalive replaces it ([future-dmzd-keepalive](../old-docs/design/future-dmzd-keepalive.md)).

## Spike (2026-11-03, rootless user and network namespaces, a veth pair)

Confirmed: both ends get an LL on link up; `ping fe80::…%haa` works; a WireGuard peer with an LL endpoint (`[fe80::…%haa]:51820`) handshakes and moves data; a ULA /126
inside the tunnel carries ping both ways. Not tested, to do on a rig or a host with the packages: keepalived with LL unicast peers (and the v4 VIP limitation),
conntrackd with an LL channel (does it set the scope id?), Kea HA with a zoned peer URL (libdhcp_ha.so exists), DAD and tentative-address timing at boot, a hypervisor
bridge with multicast snooping. keepalived and conntrack-tools are not installed here and sudo needs a password.

## Options

- **A. Keep the configured HA addresses as they are.** No work. No heartbeat on interfaces without configured addresses.
- **B. The layers above, as an opt-in mode of shared-ha, the admin may disable (owner).** Cost: new code in the daemon (discovery, pairing, LL-aware overlay and
  heartbeat); the VRRP limit stays until dmzd-keepalive.
- **C. Everything over the tunnel, including VRRP.** Rejected: hides the failing path (R-SW-24) and the 5 s handshake retry exceeds the lease.

## Recommendation

B.

## Decision

Owner (2026-11-03), verbatim: "We should absolutely do this ... Since this is primarily from shared-ha design considerations, we can let the admin explicitly disable
this scheme. I think that this idea will make the shared-ha the most viable and I think that will be a possible significant use-case for this product."
On the layers: "the rest of your recommendation and research spikes seem entirely correct", "we should keep keepalived and add a future architecture document to
describe replacing keepalived with dmzd-keepalive", "primary motivation is that this would allow heartbeats on all interfaces regardless of configuration without
affecting routing on v6 or v4", "ha0 will be either dedicated or VLAN, the sysadmin will need a choice", "Bootstrap should have some explicit approval step"
(how: [Q-HA-10](Q-HA-10.md)), "Doctor and bootstrap should detect colliding machine-id".

Meaning for the spec and the code:
- An opt-in, per-pair mode, off for every v1 document and every reference example (so no golden changes); the admin can disable it explicitly. It is a deviation: the
  row goes in docs/dev/DEVIATIONS.md with the first change that builds it.
- The HA link is a dedicated NIC or a VLAN, chosen in the config.
- keepalived stays. The replacement is described in docs/old-docs/design/future-dmzd-keepalive.md, not built.
- Bootstrap needs an explicit approval (Q-HA-10). `dmzctl host check` (doctor) and bootstrap detect a machine-id that two nodes share (cloned images give the same
  stable-privacy LL and fail DAD), and refuse with the fix (`systemd-machine-id-setup`) or use an explicit EUI-64 LL.
- The witness is not part of this (it is LAN-side and untested).
- Sysctl management belongs in the schema: [Q-CFG-4](Q-CFG-4.md).

## Actions

- [x] Spike: LL, WireGuard over an LL endpoint, a ULA inside (this record).
- [x] Spike with keepalived 2.4.3, conntrack-tools 1.4.9 and Kea HA in rootless namespaces: [ha-linklocal-spike.md](../dev/design/ha-linklocal-spike.md). Result: conntrackd and Kea take the LL directly (conntrackd via `Interface`, Kea with a raw `%ifname` zone and the same interface name on both nodes); keepalived refuses an IPv4 VIP over an LL transport, so it keeps a v4 transport (169.254/16 works) or a second instance with v6 VIPs; the LL is tentative for about 1.6 s after link up.
- [ ] Decide the pairing step (Q-HA-10).
- [ ] Schema: the mode, the link kind (dedicated or VLAN), the interfaces whose LL carries a heartbeat; validation errors; the sysctl exceptions (Q-CFG-4).
- [ ] Firewall: ND (types 135/136) and the hello, heartbeat and WireGuard ports on the HA link.
- [ ] Doctor and bootstrap: the machine-id collision check.
- [ ] DEVIATIONS row; tests; a rig phase.
