# Testing dmzd: tiers, soak and torture

Status: plan (owner request 2026-10-28). Nothing here is built yet; each tier is a task in docs/dev/PLAN.md (T14).

## HA mode names (owner, 2026-10-29)

| Name | What it is | Config | Rig |
|---|---|---|---|
| **vip-ha** | each node has its own static WAN address; a shared WAN VIP moves to the master | `ha.vip.wan` | `rigcfg.ha`; the 6in4/HE tunnel hangs off the VIP |
| **shared-ha** | one WAN address (usually one DHCP lease) on one shared MAC that the master takes over; each node keeps a private underlay NIC | `ha.wan.shared: true` | phase W, `rigcfg.ha_shared` |
| **routed-ha** | no WAN VIP, no WAN check; the WAN is a BIRD routing session | `wan.mode: bird` | not tested yet; its requirements are not known (owner, later) |

The "single-ip lease and witness" of docs/dev/PLAN.md is a separate, unbuilt feature, not a mode. Tests and reports say vip-ha or shared-ha. IPv6 on a
shared WAN is refused today, so the HE tunnel is tested in vip-ha only.

## Tiers (fast first; each tier gates the next)

| Tier | What | Where | Budget |
|---|---|---|---|
| 0a | `make validate`: the validator, its regression corpus `internal/validate/testdata/regress/` (field-shaped files, one `.errors` each; every validator defect found in the field becomes a case), the owner's error goldens, the rendered goldens and the migrators (owner, 2026-11-24: "yaml validators regression tests in the fast path") | any machine | about 10 s |
| 0 | `make check`: fmt, vet, staticcheck, unit and golden tests with `-race` (tier 0a included) | any machine, CI | under 2 min |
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
- Disk (owner, 2026-12-21: "We do want to sample disk usage"): each file system's used and free space and used inodes (`/`, `/var`, `/run`),
  and the size of `/var/lib/dmz`, `/etc/dmz`, `/var/lib/kea`, `/run/dmz` and the journal (`/var/log/journal`, `/run/log/journal`).
  `S.disk` fails when a directory of dmzd keeps growing after the warm-up (its low point rises, as a leak's) faster than 100 MB a day
  on disk or 10 MB a day in `/run/dmz` or `/run` as a whole (memory), or a file system falls under 5 % free; the journal is information
  (journald caps it).
- Pass: RSS growth under 5 % after the first hour (a process may also grow up to 2 MB: conntrackd's cache warms up; growth is judged on private memory, RssAnon + RssShmem, because a mapped cache file such as kresd's LMDB counts in VmRSS: run 950), fd and goroutine counts flat, zero HA flaps, zero failed applies, loss under 0.1 %.

### Reading a soak

Phase S (`tests/rig/suite_s.py`) has each DUT sample every 30 s (`tests/rig/stress.py sample_once`) into `stress-<node>.csv` in the rig's state directory: per daemon RSS (kB),
fds, cumulative CPU ticks (`cpu_<name>`, utime+stime) and threads (`thr_<name>`), plus load average, NIC byte totals, memory, swap, conntrack, HA state, nft size and the disk columns (`fs_<root|var|run>_used_kb`, `_free_kb`, `_inodes_used`; `du_<dir>_kb`).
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

Dispatch (stage 7b of docs/ci/RIG-CAMPAIGN-2026-11.md): `rig-suite.yml "phases: S; stress: vip; torture: on; abuse: on; applies: on; flapstorm: on; minutes: 60; failovers: on; holders: 50000"`.

Tooling: `iperf3`, `hping3` and a small connection holder in `tools/`; results as `TEST soak.* / torture.*` lines in the rig log format so the
existing report reader works. Needs the owner's go per run (shared rig, RIG-ACCESS.md).

## CI speed

- Tiers 0 to 2 run on every push in parallel jobs (Go build cache, `-race` only in the full job); the golden and differential jobs shard by example.
- Rig smoke (tier 3) on every merge to master; full (tier 4) nightly; tier 5 weekly or on demand.
- A failing tier stops the later ones; a flaky check is quarantined with a bug report, never retried silently.

## irtt probes: jitter and latency through the pairs and the tunnels (`tests/rig/irttflow.py`, `irttblocks.py`)

Steady-state, jitter- and latency-sensitive two-way UDP streams, the kind a game or a voice call is: [irtt](https://github.com/heistp/irtt) sends a fixed-rate stream and records every packet. Two profiles: **voice** (20 ms, 172 bytes, G.711) and **game** (16 ms, 96 bytes, a 60 Hz tick). irtt is built by `dmzd_build.py` into the rig tarball (pinned `IRTT_VERSION`, a build failure is a warning) and installed to `/usr/bin` on every node; a node without it SKIPs the probes.

- **Phase M** (the mesh, `suite_m.py`): blocks `m-irtt-server`, `m-irtt-voice`, `m-irtt-game`. Every client probes both others for 60 s through the site-to-site tunnels, six directed pairs at once. Result ids `M.irtt.<profile>.<src>-<dst>`; the limits are `irttflow.STEADY` (loss at most 0.5%, no outage above 300 ms, rtt p99 60 ms, jitter p99 20 ms, no duplicates, at most 2 late packets). The numbers are in every result's detail and in the job log (`IRTT <id> ...`).
- **Phases F and G** (`suite_f.py`): a voice and a game stream between every pair of clients run for the whole 240 s of the iperf3 flows, across the failover of both pairs. Result ids `F.irtt.<profile>.<src>-<dst>` (`G.` for the violent run). The finding is the **longest outage in milliseconds**, loss by direction (out and back), duplicates and late packets; the pass limit is the same silence limit as the iperf3 flows (45 s manual, 120 s violent) until the keepalived baseline is measured. The outage figures are the baseline keepalive-dmzd (R-ELECT, [../dev/ELECTOR-TORTURE.md](../dev/ELECTOR-TORTURE.md) layer 4) is compared against: **record them from every run**.
- **The other failure, reboot and boot events** (`irttblocks.py`: `window_start`/`window_end` for a window of unknown length, ended by SIGINT, which makes irtt write the record of what it measured; `unit_probe_*` for a probe that must outlive a CI job). One voice stream from the LAN client across the DUT pair to the far side, started before the event and judged after it; **only `max_outage_ms` is a limit**, the outage in ms is the finding (detail and `IRTT <id> ...` job-log line, with every outage's offset when there are more than six). The far side is cliw (the coordinator's irtt server, a transient unit `rig-irtt` started by `coord-start`, stopped by `coord-stop`) on rig-1 and the service address inside the fake ISP's namespace (`W.TARGET`, a `rig-irtt-ns` unit started by a block) on rig-sa. UDP 2112 needs no rule: the probes start on the LAN side, LAN to WAN is allowed and NATed (`lan_to_wan: allow` is the default of every rig config), the reply is conntrack. A node without irtt SKIPs; nothing else depends on it.
  - **Phase B** (`suite_b.py`, rounds R1 soft and R2 hard, `timeline`): cli1 (netns lan, 192.168.17.50) probes cliw (`L.COORD_HOST`) for 56 s across the round (hosta down, hostb carries it, hosta preempts back). Ids `B.irtt.failover.voice.cli1-cliw` (R1) and `B.irtt.hard.voice.cli1-cliw` (R2); limit `IRTT_MAX_OUTAGE_MS` 45000 (failover and takeback, as F manual).
  - **Phase E** (`suite_e.py`, scenario `normal`): a new job `e-probe` (`suite.py c3-probe`, cli1) runs beside `e-reboot`. hostb publishes `c3.applied` after its second apply and waits up to 150 s for cli1's `c3.probe-up` (the reboot goes on without it); cli1 takes a lease behind hostb, probes cliw for 300 s, judges after the stream ends. `e-client` now needs `e-verify` and `e-probe`. Id `E.irtt.reboot.voice.cli1-cliw`; limit `IRTT_MAX_OUTAGE_MS` 120000 (a reboot, as G).
  - **Phase W** (`suite_w.py`, SW4 soft and SW5 hard, `stats_flow`): cli1 probes the fake ISP's service address from the start of the round's TCP session to its check, so the window holds the failover, the ready wait and the manual takeback. Ids `W.irtt.failover.voice.cli1-cliw` (SW4) and `W.irtt.hard.voice.cli1-cliw` (SW5); limit 45000. Server block `irtt-server` (cliw, after `sw3`).
  - **Phase R** (`suite_r.py`): one stream from block `r-irtt-start` to `r-irtt-end` across every fallback case (R3 to R7). Id `R.irtt.fallback.voice.cli1-cliw`; limit `R_MAX_OUTAGE_MS` 120000.
  - **Phase Z** (`suite_r.py`, `z_irtt_start` in the barrier part, `boot-client` judges): the stream is a transient unit `rig-irtt-probe` on cli1 (the reboots end the jobs between), runs through B1 (the standby reboots) and B2 (the primary cold-boots with its peer dark), and is ended 60 s after cli1 saw DHCP and DNS on the rebooted primary. Id `Z.irtt.boot.voice.cli1-cliw`; limit `Z_MAX_OUTAGE_MS` 240000 (B2 is a cold boot of the only node and may wait the 60 s sync bound).
  - **Phase S** (`suite_s.py`, `failovers: on` only): one voice stream over the whole load window (a failover or takeback every 15 minutes is a gap in it; offsets in the log). Id `S.irtt.failovers.voice.cli1-cliw`; limit 45000. The target is the load target (cliw, or the fake ISP's service address in shared mode).
- **Analysis**: `python3 tests/rig/irttflow.py analyze FILE.json [--profile voice] [--limit max_outage_ms=500]` reads one record; `irttflow.py selftest` runs a loopback stream when irtt is installed (`go install github.com/heistp/irtt/cmd/irtt@v0.9.2`). `tests/test_irttflow.py` covers the analysis on synthetic records.
- **Field use** (any two machines, no rig): install irtt on both (Fedora `dnf install irtt`; Arch from the AUR, or `go install github.com/heistp/irtt/cmd/irtt@v0.9.2`), on the far end `python3 tests/rig/irttflow.py serve`, on the near end `python3 tests/rig/irttflow.py probe FARHOST --profile voice --seconds 60`. `--repeat 10 --gap 30` for a series, `--local ADDR` to bind the source address (the probe must leave through the interface under test), `--dscp 46` for a marked stream, `--limit max_outage_ms=500` to change a limit. The records (JSON, one per run) stay in `./irtt-records`, and `irttflow.py analyze FILE` reads one again. UDP 2112 must be open between the two ends. irtt takes long options as `--name=value`; `--local ADDR` with a space fails with "flag needs an argument" (the first mesh run, 1213, lost its probes to that).
- **Not measured**: one-way delay (it needs synchronized clocks; the round trip and the jitter of each direction do not).

## tcpflows: do established TCP connections survive a failover (`tests/rig/tcpflows.py`)

A pair can restore a UDP stream at once and still lose the TCP connections that were open (the committed conntrack entries, a reset, a stall that never ends). irtt cannot see that. `tcpflows.py` opens N long-lived connections through the pair, each sending a short line at a fixed pace and expecting the echo, and the far end also pushes a byte now and then (a push service speaks first after a quiet time). Per flow it records every echo with a wall-clock time; the summary says how many flows are alive, how many died (reset, closed, or silent for the last three paces) and the longest silence of each.

    python3 tests/rig/tcpflows.py serve                          # the far end, a host behind the WAN
    python3 tests/rig/tcpflows.py probe FAR --flows 20 --seconds 90 --pace 1 --out flows.json    # from a client behind the pair, started before the failover

Limits `max_dead` (default 0) and `max_gap_ms` (default 5000) can be set with `--limit key=value`; the exit status is 1 when one is broken. Run it beside the irtt probe in every failover test: the irtt record gives the outage of a UDP stream in milliseconds, this one says whether the connections that were open before the failover are still alive afterwards. The record starts at a UTC time printed by the probe, so a gap lines up with the journals of the two nodes (`dmzctl diag --since`). Unit tests: `tests/test_tcpflows.py` (synthetic records and a loopback run).

## Phase L: link-local HA (Q-HA-9, Q-HA-10)

`tests/rig/suite_l.py`, on phase W's shared-ha fixture (SW0 to SW1 pair plus the client) with `rigcfg.ha_ll` (schema v2, `ha.link` with the kind and the heartbeat interfaces, the
LAN ens19 as a second heartbeat interface). Ids `L.<n>.*`; it runs on the sa rig (`rig-sa-suite.yml`, which now carries W, S and L; `rig-suite.yml` carries
all three too). Dispatch (after asking the owner, docs/ci/RIG-ACCESS.md): `python3 -u tests/rig/ci_run.py dispatch rig-sa-suite.yml --suite "phases: L; he: off"`.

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
- Dispatch only after asking the owner (docs/ci/RIG-ACCESS.md): `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: N; he: off"`.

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

## Phase WT: the lease witness on the shared-ha rig (R-SW-29, Q-LEASE-6, Q-LEASE-7)

`tests/rig/suite_wt.py`, written 2026-12-01, **first run pending**, shared-ha rig only (`rig-sa-suite.yml`; the guard in `suite.py` refuses it on any other profile). The id has two letters
because every single letter A to Z is a phase already. The pair is phase I's (`rigcfg.i_pair`, manual takeback); **the witness runs on sa-cli** in its LAN namespace on its reserved address,
UDP 7947, with the pair's sync key (R-SW-29: a place both nodes reach without the WAN; sa-isp is the WAN side). Plan and the reasons: [dev/WITNESS-PLAN.md](../dev/WITNESS-PLAN.md). Ids `WT<n>.<name>`.
WT1 and WT8 to WT10 (witness-side behaviour: startup then established, the death knell, the hello) are built; WT2 to WT7 are TODO skips that name the plan's section 6 and wait for the owner's answers (Q-LEASE-8, the double-active hole, AL-WIT-2 severity, the sync key as the witness key,
the state-file failure rule) and for slice c2 (the guard uses the lease).
Dispatch (the owner or the session): `python3 -u tests/rig/ci_run.py dispatch rig-sa-suite.yml --suite "phases: WT; he: off"`. Estimated 30 minutes (setup and pairing, about 5 minutes for the blocks, WT8 waits 30 s for startup); not measured.
Rehearsal without a rig: `python3 -m unittest tests.test_rig_suite.PhaseWT`.

| Id | Requirement | What the nodes must show | Shapes |
|---|---|---|---|
| WT1 | R-SW-29 | `WT1.start` (sa-cli starts `dmzd-witness serve` as a transient unit in the LAN namespace), `WT1.running.*` (unit active, journal `serving pair 17`, `dmzd-witness status` reads the state file, a UDP socket on the LAN address), `WT1.reach.*` (each node's signed probe over the LAN is answered `info`; a probe with another key gets no answer; probes leave epoch 0), `WT1.unit` (the packaged unit passes `systemd-analyze verify`) | sa |
| WT8 | R-SW-29, contract 9.1 | `WT8.restart`, `WT8.startup.mode` (each node, twice: mode startup with the time left), `WT8.wait`, `WT8.established` (after 30 s and two probes from each node: mode established) | sa |
| WT9 | R-SW-29, contract 9.13 | `dmzd-witness stop --maintenance --back 20m` on sa-cli; `WT9.notice`: a watcher on sa-a (it probes first, the nodes' port opened by hand for the block) verifies a faulted notice, cause shutdown-planned, back 20 min | sa |
| WT10 | R-SW-29, contract 9.13 | `WT10.hello`: the witness started again with its state directory; the watcher on sa-a verifies a hello in mode startup (the peers file was kept) | sa |
| WT11 | R-SW-29, contract 9.15 | SKIP: lost-state adoption needs a node client (slice c2); the unit tests prove the rule | sa |
| WT2 to WT7 | R-SW-23, R-SW-28, R-SW-29, R-SW-31, Q-LEASE-6 | TODO skips: lease held by exactly one node; the epoch advances on failover; LAN split keeps exactly one WAN; witness down keeps the holder and raises AL-WIT-1/2; a stale epoch is fenced; doctor, status and metrics lines | sa |

## Phase SP: split-ha with published web servers (Q-FW-20, Q-HA-48; R-FW-47 to R-FW-49, R-SPLIT-3 to R-SPLIT-6)

`tests/rig/suite_sp.py`, rig 1 with both clients: hosta owns slice a (10.77.5.170, client cli1), hostb slice b (10.77.5.168, client cli3), cliw is the visitor. The same story as the bed's `S2`,
on real NICs: the apply installs HAProxy from the mirrors.

**The side path.** A split-ha node without a slice has no IPv4 address on its WAN, which on rig 1 is also the runner's NIC. Each firewall gets `rigmg0`, a macvlan on `ens18` with a spare
address (10.77.5.166, .167), and policy rules for its own traffic to CI, the coordinator and Loki. dmzd does not know of it and no check uses it. The rollback removes it.

## Phase I: the 2.0.x features that only had unit, netns or local-bed evidence (R-NAT-8..10, R-API-18..23, R-DHCP-15, R-CLI-87, R-AI-10, R-FW-41, R-LINK-11..15)

`tests/rig/suite_i.py`, written 2026-12-01, **first run pending**. The pair is phase K's shape (vip-ha on rig-1, shared-ha with manual takeback on rig-sa; hosta, hostb, cli1, cliw)
with `rigcfg.i_pair` (schema 2 and the `api` service on the LAN). Ids `I<n>.<name>`, each check names its requirement and, where one exists, its alert id; the verdict is always read
from the node (nft, conntrack, files, sockets, a daemon's answer). Every block that changes the config applies the baseline again, so a later phase or a second run starts clean.
Dispatch (the owner or the session, never the agent that wrote it): `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: I; he: off"` and
`rig-sa-suite.yml` "phases: I; he: off". Estimated 55 minutes on rig-1 (10 setup and pairing, 45 for the blocks), 45 on rig-sa (no overlay blocks); not measured.
Rehearsal without a rig: `python3 -m unittest tests.test_rig_suite.PhaseI` (wiring, configs, every judge fed good and bad output, the TLS script against a real server; part of `make check`).

| Id | Requirement | What the nodes must show | Shapes |
|---|---|---|---|
| I1 | R-NAT-8, R-NAT-9, R-NAT-10, AL-NAT-1 | `I1.nat-guard`: chain `nat_guard` at postrouting `srcnat + 10`, the counted drop on the WAN device, counter `nat_leak` loaded (both nodes). cli1 runs a UDP keepalive from a fixed source port; on the active node an entry without NAT is put in with `conntrack -I` (as conntrackd's commit does): `I1.counted` (the counter rises), `I1.never-leaves` (tcpdump on the WAN device sees no 192.168.17.x source), `I1.check-lists` (`conn nat-heal --check` lists it, deletes nothing), `I1.doctor-defect` (doctor `nat.leak` is a defect with AL-NAT-1), `I1.heal` and `I1.healed` (`conn nat-heal` deletes it), `I1.natted-again` (the next packet is NATed, the counter stands), `I1.doctor-after` (a warning, no defect). `I1.mcast-not-counted` and `I1.never-selected.*`: multicast, broadcast and link-local datagrams never count, and entries without NAT to 224.0.0.251 and 169.254.169.254 are never selected. After `dmzctl ha failover` (`I1.failover-counter`, `I1.failover-no-entry` on hostb) and the takeback (`I1.takeback-*` on hosta) the counter does not move over 12 s of real traffic and no entry without NAT is left. | both; `I1.standby` (an entry without NAT on a shared-ha standby is not selected: it has no WAN device, R-SW-35) on rig-sa only, SKIP on rig-1 |
| I2 | R-API-18 to R-API-22, AL-API-1 | `I2.pair-ca`: the same CA on both nodes in /etc/dmz/ha, key 0600, certificate 0644 (the rig makes it with openssl; **the maker `ha peer setup` needs ssh between the nodes, which the rig lacks: `I2.ca-maker` is a SKIP with that reason**, bed V20 proves it). `dmzd serve --listen <own LAN address>:8443` from the staged binaries: `I2.node-cert` (`dmzctl ha ca status`: issued by the pair CA; names the node's own LAN address, the LAN VIP, its HA-link address, its host name and `dmzd`; never a WAN address, rig-1), `I2.expiry` (the certificate's end and the CA's end are reported, about 397 days), `I2.ca-show` (the CA certificate, no key). cli1 verifies `I2.verify.hosta`, `.hostb` and `.vip` (a TLS server with the holder's certificate on the VIP) against the CA file alone, and `I2.refused-without-ca` without it. `I2.peer-ca` (rig-1): the peer sync reaches the other node with a deliberately wrong `admin.peer.api_cert_sha256`, so only the CA path (R-API-21) can have accepted it. | both; `I2.peer-ca` rig-1 only |
| I3 | R-DHCP-15, AL-DHCP-1 | `I3.rules`: the two counting rules sit after `iif lo accept`, before `ct state invalid drop` and `established,related accept`, with no verdict. cli1 sends five unicast datagrams from port 68 to the VIP, and three rounds of limited broadcast, subnet broadcast and unicast to each node's own address: `I3.counted` (the VIP holder counts exactly 5), `I3.sender-listed`, `I3.client-not-raised` (the doctor lists the client, no defect), `I3.standby-counts-nothing`. Then three datagrams from port 67 (a relay): `I3.relay-counted`, `I3.relay-raised` (doctor `dhcp.vip` defect AL-DHCP-1 naming the sender). The sets are flushed afterwards (`I3.clean`). | both |
| I4 | R-CLI-87, R-API-23, R-AI-10 | The admin overlay and `admin.peer` by hand as N11 (`I4.iface`, `I4.peer-token`, `I4.link`). A plan token is made on the primary (`I4.token-made`). dmz-mcp on cli1 (`dmz_sync_status`, config with `ca_file`): `I4.mcp-baseline` (in sync), a local change of `monitor.nflog_rate` on hosta, `I4.mcp-drift` (not in sync, the reading names `dmzctl ha sync push`). `I4.sync-push`: `dmzctl ha sync push` on hosta says pushed; `I4.shared-match` (both shared digests equal, the key on hostb's disk), `I4.mcp-in-sync`; `I4.push-twice` (nothing to push); `I4.standby-warns` (from hostb the push warns on stderr and does not refuse). `I4.token-replicated` (hostb's token file holds it with `replicated: true`), `I4.token-works.hosta|hostb` (HTTP 200 on both), `I4.token-wrong` (401). `I4.restored`: overlay, tokens and CA gone, the baseline applies with nothing changed. | rig-1 only: `i4-skip` records SKIPs on rig-sa (the hand-made overlay link is proven on the vip pair only, as N11) |
| I5 | R-FW-41 | `firewall.local_ports: [{tcp 8765}]` applied on both: `I5.local-ports` (every rule with `dport 8765` is an accept on the LAN interface, none on the WAN), `I5.lan-reaches.vip|hosta|hostb` (cli1 connects), `I5.wan-refused` (cliw does not, to each node's WAN-side address and the WAN VIP), then removed: `I5.removed` (no rule with the port) and `I5.lan-closed`. | both |
| I6 | R-LINK-11 to R-LINK-15, AL-LINK-1 | `lldp: {enabled: true, advertise: true}`: `I6.lan.lan-files` and `I6.lan.ha-files` (LLDP=yes and EmitLLDP=nearest-bridge), `I6.lan.wan-files` (no EmitLLDP in a WAN file; the top-level default does send LLDP reception to the WAN, never its advertise), `I6.lan-emits` (a frame left the LAN port within 45 s), `I6.wan-silent` (none left ens18), `I6.networkctl`, `I6.status-lldp`. **A neighbour is judged only if the fabric forwards LLDP (01:80:c2:00:00:0e); the Proxmox bridges probably do not, and then `I6.neighbour` is a SKIP "no neighbour on this fabric" with the reason, not a pass.** Then (rig-1) `wan.lldp.advertise: true`: `I6.wan.wan-files` (the WAN file carries EmitLLDP), `I6.wan-warning` (doctor `lldp.wan`, AL-LINK-1, a warning), `I6.wan-emits`; the baseline again: `I6.removed`. | both; the WAN advertise half rig-1 only (rig-sa: SKIP, the shared WAN's underlay keeps LLDP=no) |

What the rig cannot prove: the CA's maker over ssh (V20), the daemon's own AL-NAT-1 and AL-DHCP-1 alerts (the rig nodes run no dmzd service; the doctor raises the same ids from the same
state), a real LLDP neighbour, Prometheus and Terraform against the pair, a real DHCP relay pointed at the VIP. These are named in the SKIPs or here, never passed.

## DHCP/DNS storm (phase K, `tests/rig/dhcpstorm.py`)

Owner request, 2026-11-13: "we also need a dhcp/dns torture load simulator. We need scripts that can run 100s of dhcp leases in just a few seconds, I would prefer a dhcp storm. Ideally,
we would use dhcp-helper to make this happen, and create fictional remote subnets with serialized names. Spawn hundreds/thousands of DHCP leases, then check the dns timing and dnsdist behavior."
Written; first run on rig-sa 2026-11-14 (run 319), see "Known limits" below. Files: `tests/rig/dhcpstorm.py` (the generator, usable alone), `tests/rig/dnsprobe.py` (DNS latency probe, tracker helpers), `tests/rig/suite_k.py` (phase K),
`rigcfg.k_pair` (the config), unit tests `tests/test_rig_dhcpstorm.py` and `tests/test_rig_suite_k.py` (the pure parts, the event loop against an in-memory Kea, the lag tracker; run in `make check`'s Python tier).

**The generator.** One process, one event loop, no thread or socket per client: thousands of distinct MACs (`02:00:5a:HH:MM:LL`) and serialized host names (`storm00001`) do a full DISCOVER/OFFER/REQUEST/ACK at
`--rate` clients a second with `--concurrency` in flight; a lost DISCOVER or REQUEST is retransmitted (`--timeout`, `--retries`), a NAK restarts the DORA. The report: leases a second, offers lost, requests lost, NAKs,
time to the last ACK, DORA and offer latency percentiles, duplicate addresses, stray replies. `--release` sends DHCPRELEASE for every lease; `--json` writes the lease table. It refuses to run without `--iface` and
refuses the interface of the default route (the rig's management path) unless `--allow-default-route-iface`.

    python3 tests/rig/dhcpstorm.py --iface ens19 --count 2000 --rate 500 --netns lan                  (as root on cli1; the LAN NIC is in netns lan)

| Mode | What | Needs |
|---|---|---|
| `broadcast` | broadcast DISCOVER/REQUEST on the LAN NIC, replies read raw (the NIC needs no address) | any DUT; the default and what phase K runs |
| `relay-emu` | pure-Python relay: unicast to `--server` from `10.200.N.1` (IP_PKTINFO source, giaddr, option 82 circuit-id `rNNN`) for `--relays` fictional remote subnets | a Kea subnet per relay and a DUT route back to this host: both come from `lan.dhcp.relay_subnets` (R-DHCP-10, R-DHCP-11; `rigcfg.k_relay_subnets`, `via` cli1's LAN address) |
| `relay-net` / `relay-real` / `relay-net-down` | the real **dhcp-helper** (Arch `extra/dhcp-helper` 1.2): one veth pair per fictional subnet in the namespace (`rlNNN` with `10.200.N.1/24` is the relay side, `rcNNN` the client side), `dhcp-helper -n -s SERVER -i rl001 -i rl002 ...`; the storm broadcasts on the client sides | the same, plus the package (`pacman -S dhcp-helper`) |

dhcp-helper was checked in pacman (`extra/dhcp-helper 1.2-3`), so the real relay is feasible and is what K9 drives; the emulation stays because it needs nothing installed and one socket sends thousands of
relayed requests a second, while the real one costs a veth pair per subnet (at most 250) and proves what a real relay puts on the wire. **Kea answers a relayed giaddr only inside a configured subnet**: [Q-DHCP-2](../decision/Q-DHCP-2.md)
(decided A) gave the DUT the schema 2 key `lan[].dhcp.relay_subnets` (R-DHCP-10 to R-DHCP-12, R-VAL-442). `rigcfg.k_pair` sets one entry per fictional subnet `10.200.N.0/24` (N = 1..100, pool `.10` to `.250`, gateway the
default `10.200.N.1` = giaddr) with `via` 192.168.17.50, cli1's reserved LAN address where the relays run, so the DUT's replies to giaddr find their way back (R-DHCP-11). `RELAY_SUPPORTED` in `suite_k.py` is on; K9 has not run on
the rig yet.

**Phase K** (`phases: K`, `rig-suite.yml` the vip-ha pair, `rig-sa-suite.yml` the shared-ha pair; ids `K.<n>.*`). The config is `rigcfg.k_pair`: schema 2, `register_leases`, LAN `192.168.16.0/20`, pool
`192.168.18.1 - 192.168.31.250` (3579 addresses), lease time 180 s. Options in tests/rig/SUITE: `k.count: 3000`, `k.rate: 600` (default rate 200 clients/s).

| Id | What | Judged by (named constants in suite_k.py; every one is a first guess, tuned after the first run) |
|---|---|---|
| K1 | baseline | pool at least 3500, dnsdist backend up, RSS, counters, names; idle DNS latency of the zone name and an upstream name |
| K2 | the storm | leases/s over `K_RATE_FLOOR` (60), 99.5 % acked, no duplicate address, DORA p99 under 5 s; **DNS timing**: every 20th client is polled from its ACK until its name answers its address (R-DNSN-4: p95 12 s, max 15 s: a burst longer than the 10 s MaxWait rebuilds about every 10 s); a probe asks the zone name and an upstream name throughout (no SERVFAIL, timeouts under 1 %, p99 under 250 ms and 1.5 s); then 20 more MACs ask for names that are taken (R-DNSN-12) |
| K3 | the nodes | Kea holds every lease on both nodes (the standby by HA replication, within 60 s), the table has every distinct name, superseded is at least 20, every table row is an address Kea leased to that host name, both hashes equal (R-DNSN-3), dnsdist reloads at most one per 10 s of storm plus 4 and none failed (R-DNSN-4), no unit failed |
| K4 | dnsdist | over the storm, from the console (`dumpStats()`, `showServers()`, `showRules()`; the key is read by dnsdist's own client file, never printed): no SERVFAIL, no downstream timeout, no ACL drop, no refusal, the backend up with no drops, the `dmz` rule matched; latency buckets recorded. The rendered dnsdist has no rate limit and no packet cache (R-DNS-12), so "rate limiting" has nothing to report |
| K5 | every name | all serialized names resolve to their lease at the VIP and at the standby's own address (R-DNSN-5); the contested names resolve to the first holder; latency after the storm (300 queries/s, 15 s, p99 under 100 ms) |
| K6 | footprint | RSS before and after for dnsdist, Kea, dmzd, Knot; the names unit's peak under its 48 MiB MemoryMax (R-DNSN-10); `dmzctl converged`, Kea HA in touch, doctor with no defect |
| K7 | release | DHCPRELEASE for 60 %: those names are NXDOMAIN within 30 s, on the VIP and in both tables; a released first holder hands its name to the collision loser (R-DNSN-12) |
| K8 | expiry | the rest expire 180 s after the last ACK: all names NXDOMAIN within 20 s (R-DNSN-2 rule 2), tables back to the baseline, no active storm lease in Kea |
| K9 | relayed storm | dhcp-helper over 100 fictional subnets served from `relay_subnets` (Q-DHCP-2, R-DHCP-10); a 100-client probe first (none acked: stop, with helper journal, addresses, routes, a tcpdump of udp 67/68 in Loki `[k9.relay]`); then every acked client holds an address of its relay's subnet |

Dispatch (owner's rule: ask first, never beside an active run in the same concurrency group): `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: K; he: off"`.
Limits: the storm tool sends from cli1's LAN NIC only; the pair, not the single node, is covered (the single's Kea has no replication to compare); the client side times DNS lag by polling every 0.25 s.
Not measured: Kea's own per-packet statistics beyond the lease table; a storm that fails over mid-way (phases F and G are the place); IPv6.

**Known limits (run 319, rig-sa shared-ha, build b8b21d8).**
- Rate: at 400 clients/s 2000 clients ended 96.85 % acked (45 'no ack', 18 'no offer'), DORA p50 2.2 s p95 6.4 s p99 8.4 s, offer latency p95 4.1 s. The offer latency is in whole retransmit
  steps (timeout 2 s), so Kea (HA hook plus the lease hook forking dmzd per event) saturated and clients retried; the product is not proven wrong, but 400/s is beyond what that pair serves.
  The default rate is now 200/s (2000 leases in about 10 s); the floors (99.5 % acked, DORA p99 5 s) are unchanged. `k.rate: 400` reproduces the saturation; where the limit sits between 200 and 400 is unmeasured.
- Lag (ACK to first DNS answer): p50 4.5 s, p95 10.4 s, max 11 s. That is what R-DNSN-4 gives a burst longer than MaxWait (a rebuild about every 10 s, so the lag is spread over 0..10 s), so the 5 s p95 was a
  bad guess for a burst; the limit is 12 s (max 15 s). Tracked clients that never got a lease are no longer counted as unresolved (2 of the 100 were failed clients).
- Reloads: 8 dnsdist reloads against a limit of 6 on the master. Not explained yet: the count now spans the storm, the gap and the collision cohort (each is a burst of its own), the limit is unchanged and
  K3 sends the names unit's rebuild lines to Loki (`[k3.reloads.<node>]`). If it stays above the limit with the saturation gone, the debounce (1.5 s trailing, R-DNSN-4) is rebuilding between Kea stalls: a product question.
- K7.release: the release step crashed (the transport ran outside netns lan), so nothing was released and K7.table compared against a default; it is untested, not failed.
- Hook (Q-DNS-10): the numbers above are the **Go child** (`sh` then `dmzd dns-hook` per event, runs 319 and 321). Since 1.37.0 Kea starts the Zig binary `/usr/share/kea/scripts/kea-leaselink` directly; the next K2 run measures it alone (no `hook:` option: nothing falls back, and the Go-child comparison is these old runs). Unproven on the rig: K2 rate, lag and the push count with the Zig hook. Offline: `go test -run TestIntake ./internal/dnsnames` (daemon intake, 20000 events from 32 clients) and `make hook && go test -run TestHookZig ./internal/dnsnames` (the binary against `HookEvents`).
- Hook CPU per event (`tools/hook_bench.py`, 500 invocations of a successful single-lease event against a fake names socket, 2026-11-14, the dev VM): the Zig `kea-leaselink` 0.92 ms CPU (user+sys) and 1.1 ms wall; the Go child `dmzd dns-hook` 5.95 ms CPU and 5.3 ms wall (the `sh` wrapper of the old script cost more on top). The Zig binary logs nothing on the success path at its default level. The daemon-side intake is a sanity check only (`TestIntake_RDNSN4_AcceptsAnyRate`, a floor of 2000 events/s; about 6600/s with `-race`): extreme rates are not tuned (owner, 2026-11-14), the normal path's CPU is.
- K9: 0 of 2000 relayed clients got an offer; the cause is not found from code. The probe now stops after 100 clients and logs the evidence.

## Boot and fallback timing (phases R and Z, `tests/rig/suite_r.py`)

Owner, 2026-11-14: "We should pay special attention to bootstrap timing and failover/fallback behavior. Those are worth careful testing." Written, **not run** (nothing here ran on a rig).
Two phases, on the vip-ha pair (`rig-suite.yml`: hosta, hostb, cli1, cliw) and the shared-ha pair (`rig-sa-suite.yml`: sa-a, sa-b, sa-cli, sa-isp as the same roles). Both set the pair up as phase K does
(`rigcfg.k_pair`, lease names on, a 1 h lease, then `dmzctl ha pair`, Q-HA-28) so the overlay, Kea HA and the names table are the paired ones.

- **Phase R: fallback, no reboot.** Service-level and link-level events. Safe: the transient dead-man timer of every DUT block applies, and every case ends with `N.settle` (hosta MASTER, hostb a ready standby).
- **Phase Z: cold boot, REBOOTS.** Isolated, announced first (`docs/ci/RIG-CAMPAIGN-2026-11.md` stage 4b). hostb reboots (B1), then hosta reboots with its peer dark (B2).

### How every timing is recorded (and where it goes)

`tests/rig/timingfmt.py` writes each measurement twice:

| Where | Form | Read by |
|---|---|---|
| job log | `TEST Z.B1.ready-after-guard PASS [hostb] ... [12.3 s]` (the check's detail always ends in `[NN.N s]`, or `[not reached]`) and the line `TIMING Z.B1.ready-after-guard hostb 12.3` | `python3 tools/timing_report.py DIR/run-N ...` on a fetched run (`tests/rig/ci_logs.py fetch <run> --out DIR`) |
| the measuring node's journal | `logger -t rig-timing`: `phase=Z id=B1.ready-after-guard node=hostb run=321 sha=1a2b3c4d seconds=12.35 milestone=ready_after_guard boot_id=<systemd boot id>` (run = `GITHUB_RUN_NUMBER` or `unknown`, sha = the first 8 of `GITHUB_SHA` or `unknown`) | Loki (every rig node ships its journal, `tools/alloy-add.sh`); `tools/timing_report.py --loki` |
| the rebooted node's own journal, from boot | the same line format, written by `tests/rig/bootprobe.py` run by the persistent unit `rig-boot-probe.service` from early boot (`sysinit.target`): one line per milestone **as soon as it is reached**, with the time since boot (`/proc/uptime`; a systemd unit's milestone is its exact `ActiveEnterTimestampMonotonic`). A job log that the reboot lost costs nothing | Loki, and `/var/lib/dmz-rig/boot-timing.jsonl` for the verify job |

`tools/loki.py` labels every line with `rig="dmz"`, `host`, `role`, `topology`, `unit`, `level`, `syslog_identifier` (the journal's identifier, which is how `rig-diag` evidence is found). The selector is therefore
`{rig="dmz", syslog_identifier="rig-timing"}`; the `{rig="dmz"} | syslog_identifier="rig-timing"` form works too. Queries (`python3 tools/loki.py '<query>' --since 6h`; the token is read from `credentials/` and never printed):

| What | LogQL |
|---|---|
| every timing of a run | `{rig="dmz", syslog_identifier="rig-timing"} \|= "run=321 "` |
| B1, the standby's boot milestones | `{rig="dmz", host="hostb", syslog_identifier="rig-timing"} \|= "id=B1."` |
| B2, the primary alone | `{rig="dmz", host="hosta", syslog_identifier="rig-timing"} \|= "id=B2."` |
| the shared-ha pair only | `{rig="dmz", topology="shared-ha", syslog_identifier="rig-timing"}` |
| both-restart cases (R3) | `{rig="dmz", syslog_identifier="rig-timing"} \|= "id=R3."` |
| the HA link case (R4) | `{rig="dmz", syslog_identifier="rig-timing"} \|= "id=R4."` |
| overlay cut (R5), daemon kills (R6), guard kill (R7) | the same selector with `\|= "id=R5."`, `"id=R6."`, `"id=R7."` |
| one boot only | `... \|= "boot_id=<id from the B1.rebooted line>"` |
| a graph of one milestone | `max_over_time({rig="dmz", syslog_identifier="rig-timing"} \|= "milestone=ready" \| logfmt \| unwrap seconds [6h])` (the lines are logfmt) |

`python3 tools/timing_report.py --loki --run 321` tabulates one run from Loki; `--since 1d` (no `--run`) groups by run, and the table has n, min, median and max when there are two or more runs.
The job's own copy of a boot milestone and the probe's line are the same measurement: the report counts it once.

### Phase Z: the cold boot, case by case

The reboot follows phase E's guard exactly (saved directory, **persistent** dead-man timer, CI reachability check, the reboot as a plain job step so that the runner reports its job failed at once and the next job starts when it is back):
1. `arm` (in the last barrier block, or the job `z2-arm`): refuses unless the node was configured by the rig (rollback script present) and, for B1, unless both nodes passed the `pre.*` checks; writes the probe config and unit, writes and **enables** (never starts) the persistent timer `rig-boot-deadman.timer` (`OnBootSec=20 min`, 15 min for B2: it runs the rollback script), writes the go file; the job's last step (`genwf.py` `BOOT_REBOOT_STEP`) reboots in 5 s.
2. `boot-verify`: starts when the runner is back; asserts rebooted (boot id changed), timer armed and not fired, CI reachable; waits for the probe (it ends when every milestone is reached or at 600 s of uptime); records every milestone; then **hands the dead-man back** (disables the persistent timer, re-arms the transient one) so a later case cannot be rolled back by it.
3. the cleanup of phase Z (`z-clean-*`, after the whole chain) removes the persistent units, heals a dark node and rolls the node back.

| Case | What happens | Milestones (seconds since boot) | Judged by |
|---|---|---|---|
| **B1** the standby alone reboots (vip: hostb; shared: sa-b) while the pair is paired and idle | `z-arm` on hostb after `pre.*` (names tables equal R-DNSN-3, converged, Kea hot-standby, paired, hosta MASTER and hostb BACKUP) | probe, keepalived, guard (unit active), nft_hold (table `inet dmz` exists: the hold ruleset first), nft_full (`set lan_nets`: the real ruleset), kea, dnsdist, dnsdist_answers (the LAN address answers a query), names, ready (guard flag), converged (`dmzctl converged`), paired (`wgha0` and no `not paired` line), overlay (a WireGuard handshake), kea_hot_standby (Kea control socket), names_table (hash equal to the peer's, taken before the reboot), vrrp_backup | guard before keepalived (R-HA-33, R-SW-5): asserted; hold before the full ruleset (R-FW-6): asserted; every milestone reached within 600 s: asserted; ready after guard start <= 3 s + 60 s + 10 s slack on shared-ha (R-SW-6, derived), `info` on vip-ha; the rest `info` |
| **B2** the primary reboots while its peer is dark (the "bootstrap with no peer" fallback) | `z2-quiesce` on hostb (`die()`: keepalived and guard stopped, ens19 and ens20 silent, as a power cut), then `z2-arm` on hosta reboots it; `z2-client` on cli1 sends a DHCP DISCOVER and a DNS query every second from the moment hosta's reboot is announced (clocks of the two nodes within about a second) | keepalived, guard, nft_hold, nft_full, kea, dnsdist, dnsdist_answers, names, ready, converged, paired, names_table (own hash from before), vrrp_master, serves_wan (the VIP on ens18, or the shared lease on wan0), lan_vip, dhcp_listening (udp 67), kea_ha_readable; client side: client_dhcp, client_dns | MASTER within 3 s listen + 3.6 s master-down + 10 s slack of the guard's start (R-SW-7, derived): asserted; the client gets an offer and an answer (a lone survivor never stays dark, R-SW-7, R-SW-8): asserted; times `info` |
| **B2 return** | `z2-revive` on hostb: the dark peer comes back | peer_return: ready standby, converged, Kea hot-standby | within 150 s (the W.SW7 limit); hostb never MASTER beside hosta (R-SW-9) |

Not run (needs an owner decision, below): both nodes cold at once by reboot. R3 restarts the three services instead.

### Startup and shutdown scan (`tests/rig/sysdscan.py`, every clean reboot)

Owner, 2026-11-25: "start and stop as rapidly as possible without corrupting or preventing other devices from reacting to us, and without timeing out
during critical operations." After every clean reboot of the rig (phase Z's `boot-verify`, phase E's `c3-verify`) the rebooted node reads systemd's own
journal records (unit starting, started, stopping, stopped, failed; startup finished) of the new boot and of the shutdown before it, and records:

| Check | Fails when |
|---|---|
| `sysd.start.failed` | a unit of the dmzd stack (dmz*, keepalived, conntrackd, kea-*, dnsdist, the resolver, chronyd, bird, nftables, systemd-networkd) failed at startup |
| `sysd.start.timeout` | any unit's start, start-pre or job timed out |
| `sysd.online` | network-online.target came more than 15 s after userspace began (derived: R-SW-45's 10 s cap plus 5 s slack) |
| `sysd.corrupt` | the new boot shows an unclean shutdown: journald files, filesystem recovery, Kea's lease file |
| `sysd.stop.timeout` | a unit of the stack was killed or timed out while stopping (other units are named, not failed) |
| `sysd.stop.failed` | a unit of the stack failed while stopping |
| `sysd.stop.order` | keepalived, bird or conntrackd was still running when systemd-networkd began to stop: their last packets could not leave |
| `sysd.vrrp.priority0` | the node was MASTER at shutdown and keepalived sent no priority 0 (the peer waits for its master-down timer instead of taking over) |

Every unit's start and stop time, the totals (kernel, userspace, startup, network-online, shutdown) and each finding go to the journal as `rig-sysd` lines
(key=value, like `rig-timing`), so Loki keeps them; the totals are also TIMING lines (`sysd.startup_total`, `sysd.userspace`, `sysd.network_online`,
`sysd.shutdown_total`, information only: Missing SLOs). Across boots: `python3 tools/sysd_report.py --since 24h --stack` (n, median, p95 and max per node,
kind and unit, the slowest first; the failed findings; the totals per boot). On any machine, `sudo python3 tests/rig/sysdscan.py [--json] [--emit]`.

### Phase R: the fallback cases

Every case starts at a common `t0` (hosta publishes it on the coordinator, both wait), samples the VRRP state of each node every 0.5 s, and at the end the two nodes exchange their samples: `no-split-brain` (the longest time both were MASTER; tolerance 1.5 s for the sampling and the clocks) and `one-master` are asserted in every case.

| Case | Action | Timings (ids `R*.<name>`) | Spec or SLO checked |
|---|---|---|---|
| **R3** all at once, then staggered | both nodes `systemctl restart dmz-ha-guard keepalived kea-dhcp4` at `t0` (SW7 plus Kea); then the primary first and the secondary 20 s later; then the reverse | time to a converged pair per node (ready flag, `dmzctl converged`, Kea hot-standby), first MASTER after the restart; shared-ha: gratuitous ARPs of hosta (info) | later node within 150 s (W.SW7.primary-active); exactly one MASTER, no split brain (R-HA-9, R-SW-9) |
| **R4** the HA link down | hostb: `ip link set ens20 down` for 40 s, LAN up, then up | raw-down, damped-down (guard `damping.paths ha_link`), FAULT, damped-up, BACKUP again | hostb never MASTER, hosta stays MASTER (R-SW-9, R-HA-5); damped-up within the 5 s hold-up + 15 s (R-HA-25, derived); the rest `info` |
| **R5** the overlay cut | both nodes drop udp 51910 (table `inet rboot`), LAN and heartbeat paths up; cli1 sends 8 DISCOVERs | time for Kea HA to leave hot-standby, time back to hot-standby after the restore, overlay handshake again | at least one DHCP server answers (never none, Q-HA-14, R-HA-33); the number of servers is `info` ("never two" needs the Kea gate, opt-in) |
| **R6** daemons killed on the active node | hosta: `systemctl kill -s KILL` of kea-dhcp4, dnsdist, dmz-dnsnames, one at a time, 60 s each | unit active again, service answers again (per daemon) | hosta stays MASTER (nothing tracks the daemons); the return time is `info`: dns.md says the `Restart=on-failure` drop-ins are **not rendered** |
| **R7** the guard killed on the active node | hosta: `kill -9` of `dmz-ha-guard`; cli1 pings the LAN VIP every 0.25 s | guard active again, guard ready again, the longest gap in the VIP pings | guard back within RestartSec 2 s + 10 s (derived, the golden unit); shared-ha: hosta stays the holder (R-SW-5, R-SW-14: a restart on the active node resumes); vip-ha: `info` |

### Dispatch (owner's rule: ask first, never beside an active run in the same concurrency group)

| What | Command | Expected | Reboots |
|---|---|---|---|
| R on rig-1 (vip-ha) | `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: R; he: off"` | about 45 min, up to 55 if a daemon never returns | no |
| R on rig-sa (shared-ha) | `python3 -u tests/rig/ci_run.py dispatch rig-sa-suite.yml --suite "phases: R; he: off"` | about 50 min | no |
| **Z on rig-1** (announce first) | `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: Z; he: off"` | about 45 min; two reboots: hostb, then hosta | **yes** |
| **Z on rig-sa** (announce first) | `python3 -u tests/rig/ci_run.py dispatch rig-sa-suite.yml --suite "phases: Z; he: off"` | about 50 min; two reboots: sa-b, then sa-a | **yes** |

`phases: R Z` in one dispatch is allowed but R then Z run in one chain (about 95 min): dispatch Z alone when the reboot is announced separately. The jobs that reboot: `z-hostb` (its last step) and `z2-arm`; every other job only reads or restarts services.
After a run: `python3 tests/rig/ci_logs.py fetch <run> --out DIR && python3 tools/timing_report.py DIR/run-<run> --out DIR/timing.md`, or `python3 tools/timing_report.py --loki --run <run>`. Several runs: pass several directories.

### Boot and fallback timing: missing SLOs

- The startup and shutdown totals of the scan above (`sysd.startup_total`, `sysd.shutdown_total`, every unit's start and stop time): recorded, no number yet.

The spec states a number for these (asserted above): the guard's listen 3 s and sync bound 60 s (R-SW-6), a lone survivor active after the listen (R-SW-7), the 150 s of W.SW7, the 20 s soft and 30 s hard failover of W.SW4/SW5, the 26 s VIP window of R-HA-5, the ha_link hold-up 5 s (R-HA-25), the guard unit's RestartSec 2 s. Limits marked "derived" add a stated 10 s slack to those numbers; none was invented.
No requirement gives a time for the following (recorded as `info`; a spec or owner decision is needed before they can be asserted):

| Id | The missing SLO |
|---|---|
| B1.* milestones | how long a standby may take from power-on to `converged`, paired, Kea hot-standby, names table equal, in a VIP pair (R-SW-6's bound is stated for the shared-WAN guard; R-HA-33 says the VIP guard runs the same machine but gives no number) |
| B1.hold_window | how long the hold ruleset alone may be in force at boot (R-FW-6 says it comes first, not for how long) |
| B2.master-after-guard on vip-ha | R-SW-7 is a shared-WAN requirement; the VIP guard's lone-start time is the same machine but unstated |
| B2.client-dhcp, B2.client-dns | time from power-on until a lone primary serves DHCP and DNS |
| B2.peer-return | how long a returning peer may take to be a ready standby (150 s is borrowed from W.SW7) |
| R3.master-after | first MASTER after a simultaneous restart |
| R4.raw-down, R4.damped-down, R4.fault, R4.backup-again | detection of a dead HA link and the standby's recovery (R-HA-25 rule 1 says "at once", one guard tick, with no number) |
| R5.kea-left-hot-standby, R5.kea-back | Kea HA's time to partner-down and back after only the overlay is cut (Q-HA-14) |
| R6.*.unit-active, R6.*.answers | whether Kea, dnsdist and the names daemon must come back by themselves after a kill, and how fast (dns.md: no `Restart=` is rendered for dnsdist; nothing is said for Kea) |
| R7.guard-ready, R7.vip-outage, R7.vip-state (vip-ha) | the interruption allowed when the guard dies on the active node of a VIP pair (R-HA-33: a start is held in FAULT until the guard releases; the restart case is unstated) |

Unproven: all of it (nothing ran); that the probe unit runs early enough to see the hold ruleset (it starts at `sysinit.target`; `nft_hold` is polled every 0.5 s); the cross-node client clock (about 1 s); `names_table` assumes the table does not change across the reboot (no new lease); the `kea-state` helper's JSON path is the one the guard reads (`status-get`, `arguments.high-availability[0].ha-servers.local.state`); whether `dmzctl converged` is true on a primary whose peer is dark; whether the shared-ha `sw0` MAC-filter gate and the fake ISP behave after the primary reboots (B2 on rig-sa).
