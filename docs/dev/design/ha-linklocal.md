# Shared-ha over IPv6 link-local: provisional implementation plan

Status: provisional (2026-11-03). Decisions: [Q-HA-9](../../decision/Q-HA-9.md) (the mode and its layers), [Q-CFG-4](../../decision/Q-CFG-4.md) (sysctl in the schema),
[Q-HA-10](../../decision/Q-HA-10.md) (the pairing step, open). Later: replacing keepalived (a direction only, [Q-HA-18](../../decision/Q-HA-18.md)). Where a step departs from the formula's contract,
the DEVIATIONS row goes in the same commit. The mode is opt-in and off for v1 and for every reference example, so no golden changes.

## Steps (each is one or a few commits; the first three need no pairing decision)

1. **Spike: done 2026-11-03** (docs/dev/design/ha-linklocal-spike.md; open: real conntrackd packet exchange, Kea over the real tunnel, hardware): keepalived with LL unicast peers and v4 VIPs, conntrackd over an LL channel, Kea HA with a zoned peer URL,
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
   the guard's reporting (`ll_paths[].pin`, a `SECURITY:` log line on a changed key) and `KeyBearingAllowed` as the gate. *Done, second half (1.19.6, 1.20.0):* `dmzctl bootstrap` runs `ha pair` itself (step `linkpair`; the guard is stopped and started again around it, a hand-over through the guard's control socket stays open as a later refinement), and the WireGuard overlay (below).
   *Remaining:* moving the LL-hostile daemons (Kea HA peer URL, the API's peer address) onto the inner addresses (the spike showed Kea works there), a netns smoke test of the rendered overlay, a rig run of L8.

   **The overlay (Q-HA-9 layers 2 and 3).** The model (`internal/model/linkoverlay.go`) is config only: `Ha.Overlay` exists when mode is linklocal. The host state is filled in by `internal/ha/overlay.Attach`
   (called before every render: apply, API, the ruleset check): this node's pair key must exist and a stored pin must carry the peer's link-local address (`Pin.LL`, written by `dmzctl ha pair`); the gate is `pairing.KeyBearingAllowed(EffectivePin(ha.peer_key, stored), stored.Peer)`, so a
   config pin that differs from the stored key is a mismatch and nothing is made. Without all of it `Overlay.Active()` is false and nothing is rendered, no file and no firewall rule: the overlay is never created unpinned.
   Interface `wgha0`, UDP port 51910 (constant), key = the pair X25519 key (WireGuard keys are X25519), peer public key = the pin, endpoint `[fe80::…%<ha link>]:51910` (NOT in the netdev: rig run 110 showed systemd-networkd logging `wgha0: Failed to resolve host '[fe80::..%ens20]:51910', ignoring: Name or service not known`, so a scoped link-local `Endpoint=` is not accepted; the apply sets it after networkd created the link with `wg set wgha0 peer <key> endpoint [fe80::x%dev]:51910`, only when `wg show wgha0 endpoints` differs (scope ignored in the compare), so a second apply reports no change and a re-pair sets the new address; after a reboot the rendered oneshot `dmz-ha-overlay-endpoint.service` (After=systemd-networkd, waits for the link) sets it again. Chosen over a guard duty because it needs no code in the guard and no new subcommand. `wg` takes a scoped literal because it resolves the endpoint with getaddrinfo, per the wg(8) man page knowledge only, to be confirmed by the next rig run), keepalive 5 s, `AllowedIPs` = the peer's inner address /128.
   **Inner ULA derivation:** `fd` + the first 5 bytes of SHA-256(`dmz-ha-overlay/<vrid>`) is a /48 (both nodes derive it from their own config, nothing is exchanged), its first /126 is the overlay subnet, the primary is `::1` and the secondary `::2`.
   Firewall: `iifname <ha link> udp dport 51910 accept` and `iifname wgha0 ip6 saddr <peer inner> accept` in the main and hold rulesets. VRRP, the heartbeat and conntrackd stay native. A re-pair that changes the peer's address needs one apply.
7. **Rig phase (phase L, runs 96-102; run 102 25 of 26 jobs green, the one check fixed in 1.19.5):** pull each path in turn (HA link, LAN) and watch the verdicts and the failover; then the pair on the overlay.

## Tests

Table-driven unit tests per step; golden renders for a new example with `linklocal`; the netns spike scripts kept as `tools/` smoke tests where they stay useful; the rig
phase last (tests wait on packaging, per the direction of 2026-10-30).

## Not in this plan

Replacing keepalived (future note), the witness (untested), HA across L3 (LL needs one L2 segment).
