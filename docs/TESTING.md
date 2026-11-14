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
relayed requests a second, while the real one costs a veth pair per subnet (at most 250) and proves what a real relay puts on the wire. **Kea answers a relayed giaddr only inside a configured subnet**: [Q-DHCP-2](decision/Q-DHCP-2.md)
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
- Hook (Q-DNS-10): the numbers above are the **Go child** (`sh` then `dmzd dns-hook` per event, runs 319 and 321). Since 1.37.0 Kea starts the Zig binary `/usr/lib/dmz/kea-leaselink` directly; the next K2 run measures it alone (no `hook:` option: nothing falls back, and the Go-child comparison is these old runs). Unproven on the rig: K2 rate, lag and the push count with the Zig hook. Offline: `go test -run TestIntake ./internal/dnsnames` (daemon intake, 20000 events from 32 clients) and `make hook && go test -run TestHookZig ./internal/dnsnames` (the binary against `HookEvents`).
- Hook CPU per event (`tools/hook_bench.py`, 500 invocations of a successful single-lease event against a fake names socket, 2026-11-14, the dev VM): the Zig `kea-leaselink` 0.92 ms CPU (user+sys) and 1.1 ms wall; the Go child `dmzd dns-hook` 5.95 ms CPU and 5.3 ms wall (the `sh` wrapper of the old script cost more on top). The Zig binary logs nothing on the success path at its default level. The daemon-side intake is a sanity check only (`TestIntake_RDNSN4_AcceptsAnyRate`, a floor of 2000 events/s; about 6600/s with `-race`): extreme rates are not tuned (owner, 2026-11-14), the normal path's CPU is.
- K9: 0 of 2000 relayed clients got an offer; the cause is not found from code. The probe now stops after 100 clients and logs the evidence.
