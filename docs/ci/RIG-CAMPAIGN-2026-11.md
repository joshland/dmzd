# Rig campaign, November 2026 (dmzd 1.24.0)

Status: plan. Owner request 2026-11-06: a rig run for clients, failover and the other features on rig-1, rig-2 and rig-sa, then a full VPN test. Nothing here has
been dispatched. Method and rules: docs/ci/RIG-ACCESS.md (every dispatch needs the owner's go; the runs reconfigure shared nodes), docs/ci/RIG-TEST-PLAN.md,
docs/ci/TESTING.md, docs/ci/PERFORMANCE_TEST.md.

## The rigs

| Rig | Mode | Nodes | Client | Concurrency group |
|---|---|---|---|---|
| rig-1 | vip-ha | hosta, hostb | cli1 | `rig` |
| rig-2 | single | hostc | cli2 | `rig` |
| rig-sa | shared-ha | sa-a, sa-b | sa-cli | `rig-sa` |
| coordinator and fake internet | | cliw | | `rig` |

Rules: one run at a time per group; the mesh (M, F, G, P, Q) and cross-rig (X) runs use all three rigs, so nothing else may run beside them. The dmzd under test
is built from the dispatched commit (`impl=dmzd`, `dmzd_ref` empty), so the commit must be pushed first. `he: off` unless the real HE variables are set.

## What is new since the last rig runs (no rig coverage yet)

Schema v2 as the standard; routes; DNAT `from`/SNAT `to`/static ports; the Go DNS-names daemon (ledger, hook, reconcile, hash); `dns.advertise_peer`; zone sync
and AL-HA-14; `dmzd proxy` and `dmzctl --host`; the `dmzd-tools` split. BIRD/OSPF is **not** in this campaign (design notes only, docs/dev/design/bird-routing.md).
Existing phases (A, B, C, D, E, V, W, L, M, F, G, X, P, Q, S) do not exercise these, so they get a new phase **N**, below.

## Stages

Each stage gates the next: a failing stage is read, fixed and re-run before going on. Durations are from the earlier runs.

| # | Stage | Dispatch | Rigs | About |
|---|---|---|---|---|
| 0 | CI green on the pushed commit; read-only inventories | `rig-inventory.yml`, `rig-sa-inventory.yml` | all | 10 min |
| 1 | Regression of the core on dmzd 1.24: phases A B C D V (single and vip-ha, clients, firewall, NAT, DHCP, DNS, VLAN, VPN road warriors, rollback timer) | `rig-suite.yml --suite "phases: A B C D V; he: off"` | rig-1, rig-2 | 2 h |
| 2 | HA and clients: B (vip-ha failover, Kea hot standby, session survival), then W and L on rig-sa (shared-ha, link-local) | `rig-suite.yml` "phases: B"; `rig-sa-suite.yml` "phases: W L; he: off" | rig-1; rig-sa | 1 h + 1 h |
| 3 | **New features, phase N** (below), on vip-ha, shared-ha and single | `rig-suite.yml` "phases: N"; `rig-sa-suite.yml` "phases: N" | all, one at a time | 1 h + 1 h |
| 4 | Reboot recovery: phase E (hostb reboots with a persistent dead-man timer) | `rig-suite.yml` "phases: E" | rig-1 | 15 min, owner's go for the reboot |
| 4b | **Boot timing, reboots: announce first.** Phase Z: hostb reboots (B1), then hosta with its peer dark (B2), milestones from the node's own journal (docs/ci/TESTING.md "Boot and fallback timing"); phase R (no reboot) is the fallback half and needs no announcement | `rig-suite.yml` "phases: Z; he: off" (rig-1); `rig-sa-suite.yml` "phases: Z; he: off" (rig-sa); R: the same with "phases: R; he: off" | rig-1; rig-sa, one at a time | 45 + 50 min (Z), 45 + 50 min (R) |
| 5 | **Full VPN**: C again with the v2 examples; mesh M (three sites, WireGuard mesh, HE off); cross-rig X (site-to-site to a shared-ha pair, road warrior, failover under probes) | `rig-suite.yml` "phases: C"; `rig-mesh-suite.yml` "phases: M; he: off"; `rig-xrig-suite.yml` | all | 30 + 40 + 40 min |
| 6 | Failover under traffic: F (manual) and G (violent) with six iperf3 flows through both pairs and the tunnels | `rig-failover-suite.yml` | all | 40 min |
| 7 | Performance: P and Q (accounting on and off) | `rig-perf-suite.yml` | all | 50 min |
| 7b | **Torture** before the soak (tier 5 items 2 to 5, phase S extras, below): 50 000 held connections, ten applies under load, SYN and fragment floods, a flap storm, failovers on | `rig-suite.yml` "phases: S; stress: vip; torture: on; abuse: on; applies: on; flapstorm: on; minutes: 60; failovers: on; holders: 50000"; `rig-sa-suite.yml` "phases: S; stress: shared; torture: on; abuse: on; applies: on; flapstorm: on; minutes: 60; failovers: on; holders: 50000" | rig-1; rig-sa (separate concurrency groups, one dispatch each) | about 1 h 45 min each (20 min setup, the 60 min window, 10 min of settle and verdicts) |
| 8 | Soak and torture S, optional, owner's call on length | `rig-suite.yml` "phases: S; stress: vip; minutes: 120; failovers: on" | rig-1 | hours |
| 9 | **DHCP/DNS storm, phase K** (docs/ci/TESTING.md "DHCP/DNS storm"): 2000 serialized leases in about 5 s on the pair, then the lease names, dnsdist counters, DNS latency, the standby, release and expiry. Written, not run; the relayed storm (K9) is a SKIP until Q-DHCP-2 is decided | `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: K; he: off"`; `rig-sa-suite.yml` "phases: K; he: off" | rig-1; rig-sa | about 25 min (10 setup and pairing, 2 storm, 8 checks, 3 to 4 waiting for the leases to expire); target under 20 once tuned |
| 10 | **Features with no rig evidence yet, phase I** (docs/ci/TESTING.md "Phase I"): the NAT-leak guard (R-NAT-8 to R-NAT-10) with a failover and a takeback, the pair CA and the node certificates (R-API-18 to R-API-22), DHCP sent to the VIP (R-DHCP-15), `ha sync push`, the shared token and `dmz_sync_status` (R-CLI-87, R-API-23, R-AI-10; vip pair), `firewall.local_ports` (R-FW-41), LLDP (R-LINK-11 to R-LINK-15). Written 2026-12-01, not run; a neighbour is a SKIP when the fabric does not forward LLDP | `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: I; he: off"`; `rig-sa-suite.yml` "phases: I; he: off" | rig-1; rig-sa | about 55 min on rig-1, 45 on rig-sa (estimates) |
| 11 | **The lease witness, phase WT (rig-sa only)** (docs/ci/TESTING.md "Phase WT"): `dmzd-witness` on sa-cli, both nodes reach it (WT1); WT2 to WT7 are TODO skips until the owner's answers on Q-LEASE-8 and the guard wiring (docs/dev/WITNESS-PLAN.md). Dispatch: `rig-sa-suite.yml` "phases: WT; he: off"; about 25 minutes. | owner or session |

Stage 7b is written, not run (nothing ran on a rig). The extras are SUITE options of phase S, all off by default (docs in `tests/rig/suite_s.py` and `tests/rig/torture.py`):
`abuse`, `applies`, `holders: N`, `flapstorm`, `flapminutes: N`. They run one after the other with the failovers on the DUTs' timeline; a task that does not fit `minutes` is
SKIPped with the reason (60 minutes fits all of them with 10 flap minutes). Read the result in the `S.abuse.*`, `S.applies.*` and `S.flapstorm.*` lines. Needs hping3 on cliw
(`tools/rig/provision.sh` installs the `hping` package); without it `S.abuse` is a SKIP, not a failure. No SYN-specific or fragment-specific limiter exists in the ruleset: the
counters that must move are drop_log's `counter drop` and the per-source ICMP meters (`icmp4_src`, `icmp6_src`), and the SYN flood at a closed port is judged on drop_log.

Stages 5 to 7 are the VPN test: road warriors and site-to-site (C), the mesh (M), the cross-rig tunnel through a failover (X, F, G), and the load (P, Q).

## Phase N: the new features (written 2026-11-06, not run yet)

Files: `tests/rig/suite_n.py` (blocks), configs in `rigcfg.py` (`n_pair`, `n_single`: schema v2 documents, validated by the real dmzctl), wiring in `suite.py` and `genwf.py` (`phases: N` in
`rig-suite.yml` with 6 nodes, in `rig-sa-suite.yml` with 4), a judge test in `tests/test_rig_suite.py` (`PhaseN`). How each check is judged: docs/ci/TESTING.md "Phase N". Ids `N.<n>.*`, each citing its requirement id. Runs on the rig-1 pair (vip-ha), rig-sa (shared-ha) and rig-2 (single) where the check applies.

| Id | What | Pass when |
|---|---|---|
| N1 | Zone sync (Q-HA-11): change a reservation on the master only; doctor on the pair | AL-HA-14 raised naming the zone and key; after the sync push both nodes agree and the alert is gone; a differing `address` raises nothing |
| N2 | DNS names, new lease (R-DNSN-1..4): cli1 takes a DHCP lease with a hostname | the name resolves via the master's dnsdist within 5 s; a renewal causes no dnsdist reload (reload counter in `dmzctl dns status`); the table hash is equal on both nodes (hot-standby replicated, hook or reconcile) |
| N3 | Static beats dynamic (R-DNSN-2) | a static override for a name a client then requests keeps the static address; a later lease with the same hostname from another MAC supersedes the older lease record |
| N4 | Failover and failback (R-DNSN-5) | soft failover: every name resolves via the new master within 10 s (record whether the standby's hook fired: L-HA-1); failback: the returning node has the leases handed out meanwhile and the hashes converge; the names never vanish during either |
| N5 | Guards | Kea restarted on the master: no name lost (empty-Kea guard); dmzd restarted: ledger recovered, same hash; a violent kill of the daemon: same |
| N6 | `dns.advertise_peer` (R-DNSN-6) | a client's lease lists the VIP and both real LAN addresses as DNS; with the master's dnsdist stopped the client still resolves through the peer address |
| N7 | v2 NAT and routes (R-NAT-1..4, R-RT-1..4) on rig-2 and rig-1 | a port forward with `from` accepts cliw and refuses a source outside it; an SNAT `to` address is seen by cliw; a static port keeps its source port; a route to a network behind cliw is in the table and carries a ping |
| N8 | Remote CLI (R-REMOTE) | from cliw, `dmzctl --host root@hosta status` through a forced-command key with scope read works, `apply` is refused with the scope message, the audit log names the key; a plan-scope key can plan but not apply |
| N9 | `dmzd-tools` | the tools package installs alone on cliw (no dmzd), `dmzctl --version` and the skill path exist; dmzd's package pulls it in |

As written (2026-11-06): **SKIP by design until the rig has what they need** - N1's doctor and push half (no `admin.peer` overlay, token and pin on the rig), N8 (needs sshd and `dmzd serve` on hosta), N9's install half (no staged package yet), N7 on rig-sa (except the route: no second WAN source, one DHCP address). N7's route goes via the LAN client, not cliw (R-RT-1: the next hop must be inside a LAN zone).

Not tested on the rig (no BIRD in this campaign): OSPF, BGP filters, `dmzctl routing status`.

## Before the first dispatch

1. CI is green on the pushed commit (a Haiku watcher reports it).
2. Access: `dmz-ci-audit` read and `firewall-ci-dispatch` Actions write on `Firewallers/dmzd`, the org secret and variables, runners enabled (RIG-ACCESS.md; a 403 means the owner has to grant it).
3. Phase N written (done) and its judge test passing (`make check`), the workflows regenerated (`python3 tests/rig/genwf.py --check`), pushed.
4. The owner's go for each stage; stages 4, 4b and 8 need an explicit go (reboot, hours); tell the owner before dispatching 4b (stage, command, about 45 minutes per rig, two reboots each). The formula's own runs on these nodes must not be active.

## Reading the results

Per run a Haiku subagent dispatches, waits and fetches with the exact commands of RIG-ACCESS.md and reports pass/fail counts and the first failing lines. Failures
are read by the lead: a defect in dmzd gets a fix and a re-run of the stage; a defect in a test gets a fix; a baseline defect goes in `bug_reports/` (dmzd only).
Results are recorded in the commit message or the bug report that follows the run, with the run id and the commit (CI.md and CI-RUN-132.md are an example).

## Progress, 2026-11-11

| Stage | State |
|---|---|
| 0 | inventories clean (runs 202, 204, 211 for clic); all nodes on kernel 7.2.15-arch1-1 |
| 1-3 | A B C D V on rig-1 and N, L on both rigs passed after the N3/N4 rule change (runs 197, 199, 200) |
| 4 | phase E: normal reboot 37 PASS (run 205); broken-ruleset reboot (run 206) passed its recovery checks but did not exercise the hold: see docs/dev/REMEDIATION_PLAN.md S-6 |
| 5-6 | not re-run on the current build |
| 7 | not re-run on the current build (needs both groups free) |
| 8 | 120 min soaks passed: runs 208 (rig-1 vip) and 209 (rig-sa shared); reports in docs/ci/soak/ |

Pending rig work: the S-6 hold scenario, the single-node lane (clic) with its own suite, phase V for the other rig profiles (docs/dev/REMEDIATION_PLAN.md, state of play).

## Stage 4b: boot timing, reboots: announce first (written 2026-11-14, not run)

Owner, 2026-11-14: "We should pay special attention to bootstrap timing and failover/fallback behavior. Those are worth careful testing." Phase Z (cold boot, reboots) and phase R (fallback, no reboot);
cases, milestones, LogQL, SLOs found and missing: docs/ci/TESTING.md "Boot and fallback timing".

- **Announce before dispatching Z**, each time, on each rig: stage 4b, the command (`python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: Z; he: off"`, or `rig-sa-suite.yml`), expected duration about 45 minutes on rig-1 and 50 on rig-sa, two reboots each (hostb then hosta; sa-b then sa-a).
- Dead-man rules are phase E's: the saved directory (`/var/lib/dmz-rig`, the rollback script), a **persistent** timer (`rig-boot-deadman.timer`, 20 min after boot for the standby, 15 for the primary) that rolls the node back if the runner does not return, the CI reachability check in the verify job, and the reboot as a plain job step. The verify job hands the dead-man back to the transient timer; the cleanup jobs remove the persistent units.
- Never beside a run in the same concurrency group (`rig` for rig-1, `rig-sa` for rig-sa). Z B2 also leaves the standby dark for about 15 minutes (ens19 and ens20 silent; ens18 and the runner path stay up); the cleanup heals it.
- Read the result: `python3 tests/rig/ci_logs.py fetch <run> --out DIR && python3 tools/timing_report.py DIR/run-<run>`, or from the nodes' journals: `python3 tools/timing_report.py --loki --run <run>` (syslog identifier `rig-timing`).
