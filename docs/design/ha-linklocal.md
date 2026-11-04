# Shared-ha over IPv6 link-local: provisional implementation plan

Status: provisional (2026-11-03). Decisions: [Q-HA-9](../decision/Q-HA-9.md) (the mode and its layers), [Q-CFG-4](../decision/Q-CFG-4.md) (sysctl in the schema),
[Q-HA-10](../decision/Q-HA-10.md) (the pairing step, open). Later: [future-dmzd-keepalive](future-dmzd-keepalive.md). Where a step departs from the formula's contract,
the DEVIATIONS row goes in the same commit. The mode is opt-in and off for v1 and for every reference example, so no golden changes.

## Steps (each is one or a few commits; the first three need no pairing decision)

1. **Spike: done 2026-11-03** (docs/design/ha-linklocal-spike.md; open: real conntrackd packet exchange, Kea over the real tunnel, hardware): keepalived with LL unicast peers and v4 VIPs, conntrackd over an LL channel, Kea HA with a zoned peer URL,
   DAD timing. Output: which daemons keep a v4 transport, which take the LL, which need the inner ULA. Gate for steps 5 and 6.
2. **sysctl in the schema** (Q-CFG-4, decided; design: sysctl-schema.md): a `sysctl` section in v2; the HA link's IPv6 settings (IPv6 on, `accept_ra` 0, `forwarding` 0, address
   generation mode) are rendered from it.
3. **Doctor: machine-id collision.** `dmzctl host check` and bootstrap compare a salted hash of the machine-id between the nodes and refuse a match with the fix.
4. **Schema and validation** (v2): `ha.link: {mode: v4 | linklocal, kind: dedicated | vlan, vlan, heartbeat_interfaces: []}`; errors for a missing link, a VLAN without
   an id, `linklocal` with a v1 document. `mode: v4` (the default) is today's behaviour; the admin can switch the scheme off explicitly.
   *Done (step 4):* `ha.link` in schema v2 (internal/validate/halink.go, model `Ha.LinkMode` / `Ha.LinkLocal()`, generated schema fragment); linklocal adds the HA interface's IPv6 sysctls automatically (admin wins, comment names Q-HA-9). `ha.interface.address` and `ha.peer` stay required in both modes because keepalived needs a v4 transport; a later step derives an IPv4 link-local 169.254 pair.
5. **Native LL hello and heartbeat** (Go module, `internal/ha/ll`): signed UDP per interface, zones by interface name, no configured address, no route; hello for
   discovery; the verdicts per path feed the existing guard (R-SW-24). Firewall: ND (types 135 and 136), the hello and heartbeat ports on the listed interfaces.
6. **Pairing and the overlay over LL.** *Done, first half (1.19.0, Q-HA-10 option B):* `dmzctl ha pair` (internal/ctl/ha/pair.go), the pair key and pin store (internal/ha/pairing/keys.go,
   /var/lib/dmz/ha/pair.key and peer.json), the hello advertising the key (internal/ha/ll: `Frame.Pub`, `Discover`, `Announce`, the pin check in `Path.Handle`), `ha.peer_key` in schema v2,
   the guard's reporting (`ll_paths[].pin`, a `SECURITY:` log line on a changed key) and `KeyBearingAllowed` as the gate. *Remaining:* the pair command talks on the heartbeat's port itself (pair before the guard runs, or stop it; a hand-over through the guard's
   control socket is open), `dmzctl bootstrap` does not run `ha pair` itself yet, and the rest of the step (the overlay, which must call the gate) waits: the WireGuard endpoint `[fe80::…%if]`, the inner ULA by role,
   the daemons the spike put on the inner addresses. Builds on S1 of overlay-api-v2.md. Originally: (waits on Q-HA-10): the pin, `dmzctl ha pair` or the chosen option, the WireGuard endpoint `[fe80::…%if]`, the inner ULA by role,
   the daemons the spike put on the inner addresses. Builds on S1 of overlay-api-v2.md.
7. **Rig phase (phase L, runs 96-102; run 102 25 of 26 jobs green, the one check fixed in 1.19.5):** pull each path in turn (HA link, LAN) and watch the verdicts and the failover; then the pair on the overlay.

## Tests

Table-driven unit tests per step; golden renders for a new example with `linklocal`; the netns spike scripts kept as `tools/` smoke tests where they stay useful; the rig
phase last (tests wait on packaging, per the direction of 2026-10-30).

## Not in this plan

Replacing keepalived (future note), the witness (untested), HA across L3 (LL needs one L2 segment).
