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
| 4 | Rig full: A, B, C, D, E, V, W (and L for link-local HA, below) | the rig, nightly or on a release tag | about 2 h 30 |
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

### Reading a soak

Phase S (`tests/rig/suite_s.py`) has each DUT sample every 30 s (`tests/rig/stress.py sample_once`) into `stress-<node>.csv` in the rig's state directory: per daemon RSS (kB),
fds, cumulative CPU ticks (`cpu_<name>`, utime+stime) and threads (`thr_<name>`), plus load average, NIC byte totals, memory, swap, conntrack, HA state and nft size.
The file stays on the node, so at the end the job log carries it verbatim between the lines `--- samples-csv BEGIN <node>` and `--- samples-csv END <node>`,
after `--- soak verdict <node>` (JSON) and `--- samples <node>: N rows`. To report on a finished run:

    python3 tests/rig/ci_logs.py fetch <run> --out DIR
    python3 tools/soak_report.py DIR/run-<run> [--out report.md] [--svg charts/]

The report gives per node RSS, fd, CPU, thread, memory, conntrack, HA-change and S.* verdict tables with sparklines; two runs or nodes add a comparison table;
`--svg` writes standalone line charts (RSS, CPU %, conntrack, memory available).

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

Status of the five items on the rig (phase S, `tests/rig/suite_s.py`; the extras are `tests/rig/torture.py` and are written, not run on a rig yet):

| Item | Built as | SUITE option | Not built / differs |
|---|---|---|---|
| 1 Throughput | iperf3 windows every 30 min, 1 and 4 streams, both directions, 20 s each (`torture: on`) | `torture` | 16 streams, 10 min windows, UDP at line rate and the firewall-off baseline are not built |
| 2 Connection stability | held connections plus a short-connection churn (`torture: on`: 15000 and 150 a second); `holders: N` lifts it to 50 000 (port range, backlog, conntrack max and fd limits raised by the harness) | `holders`, `torture` | the 1 000 a second churn and the 30 min fixed hold are not built (the window is `minutes`) |
| 3 Apply under load | ten `dmzctl` applies (forward add/remove, DHCP reservation, VLAN link add/remove), judged on rc, held connections lost inside an apply window and probe outage near one (< 5 s) | `applies` | not during the iperf windows but during the load window; the VLAN apply is skipped on a node without ens21 |
| 4 Failure under load | soft and hard failovers every 15 min (existing) and a flap/reboot storm on the standby: link flaps, keepalived and guard restarts, a bounce (vip pair), judged on R-HA-30 (role changes at most the limit), R-HA-25 (damper), exactly one MASTER, `dmzctl ha rate-reset` | `failovers`, `flapstorm`, `flapminutes` | the storm touches the standby only; a storm on the active node is not built |
| 5 Abuse | SYN flood, then UDP and ICMP fragment floods from cliw with hping3: counters moved, LAN and management path reachable, no role change, CPU recorded, conntrack back to baseline | `abuse` | the ruleset has no SYN or fragment limiter, so the counters are drop_log and the ICMP meters; no spoofed-source flood |

Dispatch (stage 7b of docs/RIG-CAMPAIGN-2026-11.md): `rig-suite.yml "phases: S; stress: vip; torture: on; abuse: on; applies: on; flapstorm: on; minutes: 60; failovers: on; holders: 50000"`.

Tooling: `iperf3`, `hping3` and a small connection holder in `tools/`; results as `TEST soak.* / torture.*` lines in the rig log format so the
existing report reader works. Needs the owner's go per run (shared rig, RIG-ACCESS.md).

## CI speed

- Tiers 0 to 2 run on every push in parallel jobs (Go build cache, `-race` only in the full job); the golden and differential jobs shard by example.
- Rig smoke (tier 3) on every merge to master; full (tier 4) nightly; tier 5 weekly or on demand.
- A failing tier stops the later ones; a flaky check is quarantined with a bug report, never retried silently.

## Phase L: link-local HA (Q-HA-9, Q-HA-10)

`tests/rig/suite_l.py`, on phase W's shared-ha fixture (SW0 to SW1 pair plus the client) with `rigcfg.ha_ll` (schema v2, `ha.link` with the kind and the heartbeat interfaces, the
LAN ens19 as a second heartbeat interface). Ids `L.<n>.*`; it runs on the sa rig (`rig-sa-suite.yml`, which now carries W, S and L; `rig-suite.yml` carries
all three too). Dispatch (after asking the owner, docs/RIG-ACCESS.md): `python3 -u tests/rig/ci_run.py dispatch rig-sa-suite.yml --suite "phases: L; he: off"`.

| Id | What |
|---|---|
| L1 | both nodes: an ll path up per HA interface (ens20, ens19) with a peer address `fe80::`, in the guard JSON and in `dmzctl ha status`; key unpinned before pairing |
| L2 | `dmzctl ha pair --yes` on both with the guard stopped: the same code on both, `peer.json` written (0600), the paths report key pinned |
| L3 | hostb advertises another pair key: hosta reports key mismatch, the path is down, the guard logs `SECURITY:`; the key is put back and the paths pin again |
| L4 | the v4 path on ens20 cut (IPv4 only): the peer is still counted alive over LL, hostb never takes the WAN or the LAN VIP |
| L5 | the LL path alone cut (UDP 7946 over IPv6): the peer is still alive over v4, no pivot |
| L6 | all paths cut (the node dies, as SW5): takeover under 30 s, the primary takes back, 60 s later no pivot and no state change |
| L7 | the HA interface has `addr_gen_mode` 0, `accept_ra` 0, `forwarding` 0, IPv6 on (Q-CFG-4, automatic) |

No rig is needed for the wiring, the config and the judges: `python3 -m unittest tests.test_rig_suite.PhaseL` (also part of `make check`).

## Phase N: the new features of 1.24 (R-DNSN, Q-HA-11, R-NAT, R-RT, Q-REMOTE-1, Q-PKG-4)

`tests/rig/suite_n.py`; plan and stages in [RIG-CAMPAIGN-2026-11.md](RIG-CAMPAIGN-2026-11.md). Ids `N.<n>.*`. Configs are schema v2 documents from `rigcfg.n_pair` (the pair) and `rigcfg.n_single`
(hostc): `lan.dns.register_leases` and `advertise_peer`, a static override (`dns.overrides.hosts`), a forward with `from`, an SNAT with `to`, a `static_ports` rule and a route via the LAN client
(R-RT-1 needs the next hop inside a LAN zone, so the network "behind" the router is `172.30.99.0/24` on cli1's/cli2's `lo`, not behind cliw). Every one passes the real `dmzctl validate`.

- `rig-suite.yml`, `phases: N` (6 nodes): the vip-ha pair hosta+hostb with cli1, and the single hostc with cli2 (N7 only), cliw as the WAN client.
- `rig-sa-suite.yml`, `phases: N` (4 nodes): the shared-ha pair behind the fake ISP (phase W's `sw0`, `fixture`, `sw1` blocks, manual takeback), cli1, cliw.
- Dispatch only after asking the owner (docs/RIG-ACCESS.md): `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: N; he: off"`.

| Id | What | Judged by | Where |
|---|---|---|---|
| N1 | zone sync (Q-HA-11, AL-HA-14) | `dmzctl validate --peer`: equal zones and a differing `lan.address` rc 0; a changed reservation rc 1 naming `zone ens19, dhcp`. With a peer API: `dmzctl doctor --json` has a defect finding `ha.zones ens19` with alert AL-HA-14 (exit 2) on both nodes, `POST /v1/sync/push` on the master reports `zone_diff` with `dhcp`, then no AL-HA-14 and equal hashes | offline half everywhere; doctor and push half **SKIP** until the rig has `admin.peer` (overlay, token, certificate pin) |
| N2 | new lease (R-DNSN-1..4) | the hostname resolves via the master's dnsdist within 5 s; `dmzctl dns status` reload counter is unchanged 5 s after a renewal; the table row exists on the standby; the table hash (`dns status`) is equal on both nodes (published on the coordinator) | pair |
| N3 | static beats dynamic (R-DNSN-2) | a lease for a client that sends the static name's hostname leaves the static address (query and `dns leases` source `static`); two MACs with one hostname 3.5 s apart: the later one resolves and is in both nodes' tables; `superseded` is at least 1 | pair |
| N4 | soft failover and failback (R-DNSN-5) | `dmzctl ha failover --wait 20` on hosta; each name resolves at the new master within 10 s; a lease handed out after the failover (by whichever Kea answers) resolves at the new master within 20 s (count check 10 s, debounce and reload); `ha maintenance off` (vip) or `settle` (sa) for the failback; a resolver thread (0.5 s) shows no NXDOMAIN or wrong answer and no silence over 10 s; the returned node's own dnsdist answers the lease handed out meanwhile; hashes converge. L-HA-1 (did the standby's hook fire) is recorded as an info line | pair |
| N5 | guards (R-DNSN-4) | on the master: `kea-dhcp4` restarted, `dmz-dnsnames` restarted, `dmz-dnsnames` SIGKILLed (systemd restarts it after 3 s): no name lost from `dns leases`, the table hash unchanged, the lease name still in the table | pair |
| N6 | `advertise_peer` (R-DNSN-6) | the lease's option 6 is exactly the VIP then both real LAN addresses; with the master's dnsdist stopped, the resolver list is answered by hostb's real address | pair |
| N7 | NAT and routes (R-NAT-1..3, R-RT-1, 2) | cliw to the VIP/hostc on tcp/8090: allowed from cliw's address, dropped from a spare address (`from`); the forward without `from` still works; cliw sees the client as the VIP (pair) or the spare WAN address (single) for destination cliw (`to`); a udp flow from source port 5060 shows `dport=5060` in the reply tuple of `conntrack -L` (kept port); `ip route show 172.30.99.0/24` via the client on both pair nodes and hostc, and `ping` of 172.30.99.1 from each | main rig: all; sa rig: route only (the other checks are **SKIP**: the fake ISP segment has no second source address and one DHCP WAN address) |
| N8 | remote CLI (Q-REMOTE-1) | cliw: `dmzctl --host root@hosta --identity KEY status` works with a `--scope read` forced-command key; `plan` and `apply` are refused with `scope read ... not enough`; the plan key plans and is refused `apply`; `/var/log/dmz/api-audit.log` has `ssh:rig-read` and `ssh:rig-plan`. Keys are added to root's `authorized_keys` with a marker line and removed again | **SKIP** unless sshd and `/run/dmz/dmzd.sock` exist on hosta (the rig reaches nodes through the runner, not ssh) |
| N9 | `dmzd-tools` (Q-PKG-4) | `packaging/arch/PKGBUILD`: `package_dmzd` depends on `dmzd-tools`, `dmzd-tools` depends on `openssh` only; with a staged package in `/var/lib/dmz-rig/pkg`: `pacman -U` alone on cliw, `dmzctl --version`, the skill directory, no `dmzd` package; removed afterwards | static half always; install half **SKIP** until CI stages built packages (the open action of Q-PKG-4) |

No rig is needed for the wiring, the configs and the judges: `python3 -m unittest tests.test_rig_suite.PhaseN`.
