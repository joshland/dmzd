# Testing dmzd: tiers, soak and torture

Status: plan (owner request 2026-10-28). Nothing here is built yet; each tier is a task in docs/PLAN.md (T14).

## HA mode names (owner, 2026-10-29)

| Name | What it is | Config | Rig |
|---|---|---|---|
| **vip-ha** | each node has its own static WAN address; a shared WAN VIP moves to the master | `ha.vip.wan` | `rigcfg.ha`; the 6in4/HE tunnel hangs off the VIP |
| **shared-ha** | one WAN address (usually one DHCP lease) on one shared MAC that the master takes over; each node keeps a private underlay NIC | `ha.wan.shared: true` | phase W, `rigcfg.ha_shared` |
| **routed-ha** | no WAN VIP, no WAN check; the WAN is a BIRD routing session | `wan.mode: bird` | not tested yet; its requirements are not known (owner, later) |

The "single-ip lease and witness" of docs/PLAN.md is a separate, unbuilt feature, not a mode. Tests and reports say vip-ha or shared-ha. IPv6 on a
shared WAN is refused today, so the HE tunnel is tested in vip-ha only.

## Tiers (fast first; each tier gates the next)

| Tier | What | Where | Budget |
|---|---|---|---|
| 0 | `make check`: fmt, vet, staticcheck, unit and golden tests with `-race` | any machine, CI | under 2 min |
| 1 | Differential: dmzd vs `tools/pyref.py` on every example and a fuzzed config corpus (render and validate) | CI | under 3 min |
| 2 | Netns tests: apply a rendered ruleset in a network namespace (needs root or a user namespace), send packets, assert verdicts; HA guard state machine with an injected clock | CI runner with `unshare -Urn` | under 5 min |
| 3 | Rig smoke: A1 apply, C2 idempotence, V (VLAN on the trunk NICs), one DHCP/DNS/NAT pass | the rig, one DUT | about 15 min |
| 4 | Rig full: A, B, C, D, E, V, W | the rig, nightly or on a release tag | about 2 h 30 |
| 5 | Soak and torture (below) | the rig, nightly or on demand | hours |

Rule: a rig check exists only if tiers 0 to 2 cannot show the same thing. Every check names its requirement id (`R-<AREA>-n`).

## Porting the formula's tests

The rig suites (suite_a/b/c/e/v/w, about 6000 lines of Python) stay in the formula repository for now: they are shared with the Ansible
formula and `impl=dmzd` already drives them. Port only what the formula cannot test:

1. Port to Go (tiers 0 to 2): the formula's pure-Python unit tests (`tests/test_*.py`, 34 files) that have no Go equivalent yet; keep the golden ones as they are.
   First step is a table, `docs/TEST-MAP.md` (generated: `make testmap`, `python3 tools/testmap.py --check`): requirement ids, the formula tests the spec names, the Go tests that cite them, or "MISSING". Golden tests cover many requirements without citing them, so MISSING is an upper bound: port the test or add the citation where a test already covers it.
2. Keep in the formula: the rig suites, until parity (T13) is green. After parity, port the A, B, V smoke subset to a dmzd-owned Go or Python
   runner (decision needed: the rig is shared, Q-RIG-n).

## Soak (tier 5)

Goal: nothing leaks or drifts over days. One DUT pair in HA with a steady, modest load.

- Duration 24 h nightly; 7 d before a release.
- Load: cli1 (VLAN 10 and 20 on the trunk) runs 200 short HTTP and DNS requests per second plus 20 long-lived TCP connections; cliw acts as the internet.
- Every 15 min: `dmzctl apply` of an unchanged config (must be a no-op, R-APPLY idempotence) and of a config with one rule toggled.
- Sampled every minute into one CSV: dmzd RSS and open file descriptors, goroutine count, nft ruleset size, conntrack count, Kea and
  resolver memory, DHCP lease count, HA state (no flap), WAN and LAN packet loss.
- Pass: RSS growth under 5 % after the first hour (a process may also grow up to 2 MB: conntrackd's cache warms up), fd and goroutine counts flat, zero HA flaps, zero failed applies, loss under 0.1 %.

## Torture (tier 5)

cliw (the internet) and cli1 (the LAN, over the trunk NIC) are the endpoints; hosta is the DUT. All run as tagged traffic on VLAN 10 and 20.

1. **Throughput**: `iperf3` TCP, 1 and 16 streams, both directions, 10 min each, through NAT; then UDP at the NIC's line rate. Record Gbit/s,
   retransmits, DUT CPU. Pass: within 10 % of a plain-router baseline measured once with the firewall off.
2. **Connection stability**: 50 000 concurrent TCP connections held 30 min (a small Go or Python holder on both ends) while a second
   stream opens and closes 1 000 connections per second. Pass: no connection lost that the ruleset allows; conntrack count returns to baseline.
3. **Apply under load**: during test 1 run `dmzctl apply` ten times (rule change, VLAN add, DHCP change). Pass: no established flow is
   dropped by an apply that does not remove its rule (R-APPLY hold ruleset), and the throughput dip is under 5 s.
4. **Failure under load** (HA pair): kill the active node during test 2. Pass: failover within the spec's time, established connections survive (conntrackd).
5. **Abuse**: SYN flood and a fragment flood from cliw at the WAN. Pass: the DUT stays reachable on the LAN, the management path (ens18) is unaffected, and the rate-limit rules count.

Tooling: `iperf3`, `hping3` and a small connection holder in `tools/`; results as `TEST soak.* / torture.*` lines in the rig log format so the
existing report reader works. Needs the owner's go per run (shared rig, RIG-ACCESS.md).

## CI speed

- Tiers 0 to 2 run on every push in parallel jobs (Go build cache, `-race` only in the full job); the golden and differential jobs shard by example.
- Rig smoke (tier 3) on every merge to master; full (tier 4) nightly; tier 5 weekly or on demand.
- A failing tier stops the later ones; a flaky check is quarantined with a bug report, never retried silently.
