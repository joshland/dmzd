# Development summaries

A short report on where development stands, written about every **four hours of active work** (owner request, 2026-11-13) and at the end of a work session.
One file per report: `YYYY-MM-DD-HHMM.md` (local time of the machine the work runs on). Newest last in the table below.

Each report has the same sections, so two reports can be compared:

1. **Built** since the last report (commits, version, requirement ids).
2. **Proved on the rig** (run numbers, pass and fail counts, build commit) and **unit-tested only**. The two are never merged: a requirement is not "verified" until a named test, rig block or golden covers it.
3. **Failing or unexplained** (what fails, what is known, what is not).
4. **Decisions** made or waiting for the owner.
5. **Pushes** used (budget), CI state.
6. **Next** (in order).

The remediation plan ([../REMEDIATION_PLAN.md](../REMEDIATION_PLAN.md)) keeps the per-item status table; a summary says what changed in it.

| Report | Version | Build on the rig |
|---|---|---|
| [2026-11-13-1940](2026-11-13-1940.md) | 1.35.5 (local), 1.35.4 pushed | 89bb12a |
| [2026-11-14-1925](2026-11-14-1925.md) | 1.37.4 | 0398b16 (chain 13 running) |
| [2026-11-15-0645](2026-11-15-0645.md) | 1.37.6 | 44fc724 (K runs 413, 414) |
| [2026-11-16-1550](2026-11-16-1550.md) | 1.40.0 (feature/next-release, local) | none (no rig run) |
| [2026-11-16-1952](2026-11-16-1952.md) | 1.40.9 (master, pushed) | ee4fc89 (rig runs 450, 453, 458) |
| [2026-11-17-0430](2026-11-17-0430.md) | 1.40.24 (master, pushed) | 6dc4c0a, fd6d493 (runs 485 to 513) |
| [2026-11-21-1500](2026-11-21-1500.md) | 1.40.69 (master, pushed) | none (unit tests only) |
| [2026-11-21-2215](2026-11-21-2215.md) | 1.40.74 (master, pushed; audit, freeze, journal, runbook, CI green run 739) | none (unit tests only) |
| [2026-11-22-0043](2026-11-22-0043.md) | 1.40.77 (master, pushed to 947587c) | none: run 752 lost at the first takeover; rig 1b nodes need consoles |
| [2026-11-22-1746](2026-11-22-1746.md) | 1.40.79 (master, pushed to db183f8; CI run 753 green) | local KVM bed tests/vm: V1-V4 36/0, V5 11/0; no rig (rig 1b down) |
| [2026-11-22-2045](2026-11-22-2045.md) | 1.40.82 (master, pushed e976126) | local KVM bed V1-V12; rig run 757 P2 passed on hostb-2; runs 760, 763 lost nodes (report-47, fixed after) |
| [2026-11-25-0800](2026-11-25-0800.md) | 1.40.96 (master, pushed to 465b95c; Q-MIG-5 validator, reports 53 to 56) | 4eb62dd, 9232c43 (runs 782 to 797); chain 3 running |
| [2026-11-27-0607](2026-11-27-0607.md) | 2.0.17 (master, pushed to 19b18d9; Proxmox campaign B and D, report-69) | 19b18d9 (runs 884 to 901); main chain lanes running |
| [2026-11-27-2125](2026-11-27-2125.md) | 2.0.19 (master, pushed to 48de588; reports 70 and 71 fixed, Q-NET-7, Q-RTG-5) | 48de588 (runs 926 to 932); torture, recheck and soak chain running |
| [2026-11-30-2300](2026-11-30-2300.md) | 2.0.47 (master, pushed to 98983901) | 37c3b22f run 1040 (129/131); 98983901 campaign running |
| [2026-12-05-2015](2026-12-05-2015.md) | 2.1.17 (master, pushed with this summary; code citations 219 -> 8, Q-CFG-12 pair sync test, Q-HA-45 raised) | run 1265 stalled (sa-a runner), waiting for the owner to cancel |
| [2026-12-06-0030](2026-12-06-0030.md) | 2.1.24 (master and dmzd-testing; Q-FW-19, Q-HA-45, Q-CFG-13, report-102/103, Fedora daemon rpm) | overnight regression on every rig; Q-HA-46 and Q-CFG-14 open |
| [2026-12-05-1840](2026-12-05-1840.md) | 2.1.17 (master, pushed to b4051ae6; Q-CFG-12 dhcp in dmzd.yml, report-99 natleak tunnel networks, decision audit, citations) | run 1260 (failover, F/G pass but doctor sa-b, report-100); run 1265 stalled (sa-a runner) |
| [2026-12-05-1700](2026-12-05-1700.md) | 2.1.15 (master, pushed to 9810be25; two-file configuration, explicit WAN/LAN takeover, FILE-INDEX) | 93e43f3d runs 1253, 1254 (failures: harness, K6, WT1); 9810be25 runs 1257, 1258 running |
| [2026-12-06-1145](2026-12-06-1145.md) | 2.1.34 | 70818c56 (rig-1b provisioning, run 1328) |
| [2026-12-06-1330](2026-12-06-1330.md) | 2.1.42 | f7e15d44 (runs 1337-1339), eb76ce81 pushed |
| [2026-12-10-0940](2026-12-10-0940.md) | 2.1.68 (master, pushed to e412e265) | SELinux module 1.0.0: the Fedora VIP pair and DHCP enforcing (runs 1538, 1542, 1549, 1552); reports 119 to 123; Q-VPN-5 raised |
| [2026-12-11-0100](2026-12-11-0100.md) | 2.1.71 (master) | Fedora IPsec enforcing clean; keepalive-dmzd torture: starvation fix, netlink lab host; Q-HA-51 to 54 raised; report-127 closed |
| [2026-12-12-1000](2026-12-12-1000.md) | 2.1.84 (master, pushed to 66bc91e3) | split-ha steps 1 to 4 (the guard elects); reports 66, 86, 130 to 132; rig regression waves running |
| [2026-12-12-1315](2026-12-12-1315.md) | 2.1.86 (master, pushed to ee0d66fb) | split preempt default (Q-HA-48), key mismatch (Q-HA-54), report-55 closed, Q-NET-10 raised; shared torture, X, IP green |
| [2026-12-12-1955](2026-12-12-1955.md) | 2.1.90 (master, pushed to 5d08267f) | reports 134, 135 (the torture's vlan-add), Q-RTG-8 and Q-NET-10 built, snippets, INV-7 closed, INV-8 in the master's conntrack |
| [2026-12-13-0040](2026-12-13-0040.md) | 2.1.90 (master, pushed to 2fc306d5; budget spent) | INV-8 cause: conntrackd without an external cache echoes flows back (report-136, Q-HA-59); rig-sa 88/88 |
| [2026-12-13-0610](2026-12-13-0610.md) | 2.1.91 (master, pushed to f8b4fd71) | Q-HA-59 A built (external cache again), report-136 proved (0 failed); S, F G, rig-sa, B C N, Fedora, mesh green; soak 1702 green |
| [2026-12-17-0530](2026-12-17-0530.md) | 2.5.6 (master, pushed to eaa43def) | 2.5.6: mesh, cross-rig, failover, performance, reboots, torture and soak green (runs 1809 to 1819); regression on 2.5.1 and 2.5.3 |
| [2026-12-19-0107](2026-12-19-0107.md) | 2.5.11 (master, pushed to 143f1e5a; multi-WAN in 11 local commits) | local KVM bed V30 18/18 (multi-WAN); no rig |
| [2026-12-20-1900](2026-12-20-1900.md) | 2.5.14 (master, pushed to a4a9b08d) | bed V30 to V32; rig run 1887 (phase MW) |
| [2026-12-21-2135](2026-12-21-2135.md) | 2.5.19 (master, pushed to 96b81239) | CI 1941/1943 9/9, testing builds 1942/1944 13/13; no rig |
