# BIRD and internal routing: design notes

Status: **design notes; the implementation resumed 2026-11-16** (Q-RTG-1 decided: internal BGP in `routing:`, HA H2). Earlier (owner, 2026-11-06) it was deferred. What exists
is the S3 first cut from docs/dev/design/routing-nat-v2.md (`routing:` section, `internal/render/routing.go`, `internal/validate/routing.go`,
`dmz-routing.conf`) and the older WAN/VPN BGP renderer (`internal/render/bird.go`, R-BIRD-*). Nothing has run against a real BIRD or on a rig.

## What exists

- `bird:` (WAN/BGP over VPN tunnels): `/etc/bird/dmz-vpn.conf`, one `protocol bgp dmz_<peer>` per peer, HA-gated by `bird-gate.sh` (disabled on the VRRP backup).
- `routing:` (internal routing): `/etc/bird/dmz-routing.conf` with typed filters (`dmz_rtg_<name>`), a static protocol exporting the `routes:`, and OSPF v2/v3
  areas and interfaces. The operator owns the main `bird.conf` and includes both files; `dmz-example.conf` is a starting point.
- Apply: `bird -p -c %s` validates, `reload bird` follows. dmzd never stops bird.

## Known gaps (to resolve before the implementation is called done)

| # | Gap | Notes |
|---|---|---|
| B1 | Never run against BIRD | bird is not in the dev environment. First step: install bird in CI (or a container) and run `bird -p` on every rendered routing file; golden plus syntax check. |
| B2 | Static route `metric` not rendered | networkd gets it; BIRD's `route ... via ...` takes no metric. Options: `preference`, or `krt_metric` in an export filter, or document that BIRD routes ignore it. |
| B3 | OSPF md5 key file format | The renderer `include`s the key file, which must hold BIRD's `password "..." { id N; algorithm hmac sha256; }` block. Decide: dmzd generates the block from a plain secret file (so `dmzctl secret generate --kind ospf` writes it), or the file stays operator-written. |
| B4 | HA plus OSPF is refused (R-RTG-3) | Needs a design for who speaks OSPF on a pair: both nodes with the VIP as router id? only the master (like the `dmz_*` gating)? A rig run decides. Keep the refusal until then. |
| B5 | `passive` renders `stub yes` | BIRD has no passive option; verify the semantics (stub interface announces the network but forms no adjacency) match what users mean. |
| B6 | Route filtering depth | Today: match prefix (+or_longer), source, set preference and ospf_metric, accept/reject, per-filter default. Missing: community and AS-path matching (BGP), prefix length ranges, `bgp_path` for the WAN BGP, and a test harness that evaluates filters (`birdc eval` or `bird -p` plus a table). |
| B7 | BGP on the WAN/VPN side uses the same filter language? | Today `dmz_in_*` and `dmz_out_lan` are generated, not user-typed. Decide whether `routing.filters` may be referenced from `bird.peers`. |
| B8 | Router id | Taken from the `bird` section when both exist (validated equal); on an HA pair the id must not be the VIP. Document and validate. |
| B9 | BFD, graceful restart, ECMP | Not designed. BFD is the usual companion of OSPF on a firewall pair; graceful restart matters for the reload path. |
| B10 | Status and alerts | `dmzctl routing status` exists (R-RTG-4); no alert for a lost neighbour yet (monitor module). |
| B11 | Redistribution safety | A bad export filter can leak the WAN default or the VPN prefixes into OSPF. Add default-deny export, a lint that warns on `accept` without a match, and a plan-time diff of what would be exported. |
| B12 | Remote subnets as zones | Future wish: a route-reached network as a first-class zone (firewall rules, DNS, DHCP relay). Depends on B4 and the alias work. |

## Order when the implementation resumes

B1 (CI bird, syntax check of all goldens) first, because every other item needs a real parser. Then B3 and B2 (small), B8, B5, B11, B6, B10, then B4 with a
rig run (needs the owner's go-ahead), then B9 and B7.

## Rules that stay

- Rendered from typed models; keys are files at mode 0600, never inline; filter names are unique and a referenced filter must exist.
- No requirement ids beyond R-RTG-1..4 until the open items above are decided; new ones are added to docs/spec/routing.md as they are written.

## The BGP rig plan (Q-RTG-1, owner 2026-11-16: "mark it up for intense rig work")

Local status: the mechanism of H1 to H5 below is built (R-RTG-8) and proven on real BIRD in unprivileged namespaces (`TestRouting_RRTG8_StandbyPreferenceInNetns`: the preference, the role swap, no session reset); everything else in this plan, the real keepalived state changes, the VIP moving, failover under traffic, the power-off runs and the shared-WAN pair, is rig work and has not run.

The clients play the BGP side with **remote network namespaces**, the pattern of `tests/rig/ispfix.py` and `birdfix.py`. Nothing below has run: the blocks are
written first, as `tests/rig/suite_r2.py` (phase `BGP`), and the owner announces each run (CLAUDE.md).

**The fixture (one per client: cli2 on rig-2, cli1 on rig-1, sa-cli on rig-sa).** Three namespaces on the client, all built by one generator
(`tests/rig/bgpfix.py`, unit tested and run against a real BIRD in `tests/test_bgp_fixture.py`):
- `core`: a router on the zone's L2 (a macvlan of the client's LAN NIC, its own MAC and an address from the DUT pool, `.31`), BIRD with AS 65100 (private), peering with the DUT
  address (single) or with both node addresses (pair); it announces `10.200.1.0/24` and `10.200.2.0/24` (permitted), `10.200.9.0/24` (must be refused by the DUT's import
  filter) and, in one block, `0.0.0.0/0`; it forwards between its LAN side and `far`.
- `far1`, `far2`: hosts behind `core` (veth, `10.200.1.10`, `10.200.2.10`) with a TCP echo and ICMP, default route via `core`: the remote networks that only BGP makes reachable.
- `lan` (exists): the LAN client that must reach `far1` and `far2` through the DUT.

**Blocks, single node (hostc + cli2): written as phase `Y` (`tests/rig/suite_y.py`, rig-single-suite.yml, `phases: Y`; the fixture is `tests/rig/bgpfix.py`; first run pending).** Writing it found two bugs before any run: the firewall had no rule for a neighbor's tcp 179 and no within-zone forward rule for the networks a LAN neighbor announces (fixed in 1.40.5, R-RTG-5).

**Blocks, single node (hostc + cli2):**
- B1 session `Established` within 30 s of apply (`birdc show protocols`, and `dmzctl routing status`).
- B2 import filter: the DUT's kernel table holds `10.200.1.0/24` and `.2.0/24` and **not** `10.200.9.0/24`; the rejected route is in `birdc show route filtered`.
- B3 export: `core` learns the zone's LAN prefixes and nothing else (no WAN, no management network).
- B4 **effectiveness**: from `lan`, ICMP and a TCP echo to `far1` and `far2` succeed through the DUT and `core`, and the return path works; the conntrack entry and the firewall counter show the flow.
- B5 filter change: remove `10.200.2.0/24` from the import filter and apply; the route leaves the kernel and the flow to `far2` fails within 10 s; restore it, it returns.
- B6 `default_originate`: `core` receives `0.0.0.0/0` from the DUT; with it off, it does not.
- B7 `core` restart and a 10 s link cut: the session re-establishes and the routes return; time recorded.
- B8 a second apply changes nothing (idempotence) and a changed neighbor ASN restarts only that session.
- B9 scale: `core` announces 2000 /24 prefixes; the DUT's CPU, memory and the time to install them are recorded (soak-adjacent, not a gate).
- B10 refusals and warnings: an inline password is an unknown key; HA together with `routing.ospf` is still refused.

**Blocks, vip-ha pair (hosta + hostb + cli1): H2, "both nodes speak BGP always".**

Written as phase `H` (`tests/rig/suite_h.py`, rig-suite.yml, `phases: H`; blocks H1 to H5; H6 and H7 and the shared-WAN pair are not written yet; first run pending).
- H1 both nodes `Established` with `core`; the standby's routes carry the role penalty (AS-path prepend or MED, as chosen in the spec) and `core` prefers the MASTER's.
- H2 next hop: with `next_hop: vip` both nodes announce the VIP and `lan` reaches `far1` whichever node `core` picked; with the node's own address as the next hop the penalty decides.
- H3 **failover under traffic**: stop keepalived on the MASTER (and, in a second run, power the node off); a TCP stream `lan` -> `far1` and a ping run throughout; time to recovery is recorded, the standby's session is not reset (its uptime in `birdc` keeps counting), the role penalty moves to the other node within 5 s.
- H4 failback: no flapping of the sessions, the penalty returns, traffic uninterrupted beyond the VRRP preempt gap.
- H5 `birdc configure` on role change does not drop either session (a role file, not a restart); a reload under traffic loses nothing.
- H6 split brain (the HA link cut, both claim MASTER): `core` sees two equal paths; the flow survives and the guard's alert fires; no route loop.
- H7 the pair's config sync carries the BGP section to the peer, the penalty differs per role, and the doctor reports a neighbor that is down on either node.

**Blocks, shared-WAN pair (sa-a + sa-b + sa-cli):** the same H1 to H7 on the LAN side, plus: the node that holds the WAN lease is the one `core` prefers, a lease move
(R-HA-14 path) moves the preference, and the BGP sessions on the LAN are unaffected by the WAN lease change.

**Instrumentation.** Every block records `birdc show protocols all` for both ends, the DUT and `core` route tables, and `journalctl -u bird` to Loki; a failure prints them.
