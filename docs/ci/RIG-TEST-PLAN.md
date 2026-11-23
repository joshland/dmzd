# Rig test plan for dmzd (T13)

What the rig has to prove before dmzd replaces the formula: **parity** (Q-CORE-1) in the three modes that matter, with every critical feature, on the real
nodes. The rig, its addressing and its safety rules are not repeated here: [RIG-NETWORK.md](RIG-NETWORK.md), [RIG-ACCESS.md](RIG-ACCESS.md) and the formula's
`docs/ci/TEST-PLAN.md` (sections 1 and 3; its ids A to SW are the ids used here). The tier-0 to 2 plan is [TEST-PLAN.md](TEST-PLAN.md).

**Baseline.** The inherited suite passed every phase (A, B, C, D, V, W, and E on demand) in runs 114 to 116. dmzd has to pass the
same checks with the same ids. A check that passes for the formula and fails for dmzd is a dmzd defect until a decision record says otherwise.

## 1. The three modes

| Mode | Name in the formula | Nodes | Config family (`reference/examples/`) | Phases |
|---|---|---|---|---|
| **S** single | standalone gateway | hosta (isonet1) and hostc (isonet2), each alone; clients cli1, cli2; cliw is the WAN peer | `rig/gateway-hosta.yml`, `rig/gateway-hostc.yml` (+ the per-test variants the harness generates) | A, V, C, D, E |
| **H** HA, two WAN addresses | HA pair with a shared WAN VIP | hosta + hostb on isonet1, HA link `ens20` (isomesh), WAN VIP `10.77.5.170`, LAN VIP; cli1, cliw | `gateway-ha-*.yml` family (the harness derives the pair's configs from the rig base) | B (and the `H.*` blocks with `he: on`) |
| **W** single-IP HA | `ha.wan.shared`: one WAN MAC and one DHCP address for the pair | hosta + hostb behind the fake ISP gateway on cliw (`100.64.77.1/24`, one lease `100.64.77.10`); cli1 | `gateway-ha-shared-wan*.yml` | W (SW0 to SW13) |

Mode S is also where the single-box features that do not need a pair are proven; modes H and W prove the same features *under HA* (VIP addresses, state sync,
the guard), so every feature below lists the modes it must pass in.

## 2. Critical features by mode

"x" = must pass in that mode; the id column is the formula's id (formula TEST-PLAN section 3), so one check covers one row in each phase that runs it.

| Feature | Ids | S | H | W |
|---|---|---|---|---|
| Apply lifecycle: first apply, second apply `changed=0`, invalid config refused before any write, `nft -c` failure keeps the old ruleset, `--tags` | C1, C2, C5, C6, C7 | x | x | x |
| Hold ruleset first, fail-closed boot; reboot comes back by itself | C3 (phase E), hold in SW | x | | x (reboot variants, owner's go) |
| Rollback guard of the rig itself | A8 (phase D) | x | | |
| A broken ruleset at boot leaves the hold in force while the network is up: the hold loaded and the real ruleset not, `icmp` and ssh from the LAN answered, no ssh from the WAN side with the default `hold_ssh: lan`, nothing forwarded (R-FW-5, R-FW-6, Q-FW-11 = C, S-6) | C3.hold-in-force, C3.hold.icmp, C3.hold.ssh, C3.hold.ssh-wan (phase E, SUITE `c3: brokenrules`; block written, not yet run; stage 4 reboots hostb, the owner's go) | x | | |
| The API listener from the LAN: with `api` in `lan_to_local` a LAN client reaches `dmzd serve --listen <LAN address>:8443` over TLS with a bearer token (no token or a wrong one: 401), without `api` the port is closed, and the WAN side never reaches it (R-API-8, R-API-3) | AP.api.* (phase A, blocks `api-lan-*`; block written, not yet run) | x | | |
| A pair at pair-protocol N and N-1 syncs and holds AL-HA-15 back (`ha.drift` "held back"); two versions apart the push is refused with `pair protocol skew`, AL-HA-16 `version` is raised and the peer's document is unchanged (R-HA-31, A-3) | N11.* (phase N, blocks `n11-*`, on the vip-ha pair with a rig-made admin overlay; block written, not yet run) | | x | |
| An edit through the daemon: confirm at once, pending until confirmed, rollback at the end of the window (R-APPLY-49, R-APPLY-52, R-APPLY-53) | AP (phase A, `daemon-path`; passed on both nodes in run 222 after report-08) | x | | |
| The packaged `dmzd.service` runs under its confinement, applies an edit, is not refused by the syscall filter or a capability; its exposure score is recorded (S-9, R-SEC-25) | AR (phase A, `unit`; passed on hosta and hostc, score 7.0 MEDIUM; the guard unit: run 231, W and L, 459 PASS) | x | | |
| The failover verdict and the role history on both pair nodes (R-HA-27, R-HA-29) | L.ready, L.history (phase B, block `haup`; passed on hosta and hostb in run 214) | | | |
| `dmzctl diag` on a real node: items, sampled rates, and an anonymized archive that holds none of the node's MACs, addresses or names (R-CLI-41, R-CLI-42) | AQ (phase A, `diag`; passed on hostc in runs 215 and 222) | x | | |
| The Terraform cycle on the single-node DUT: provider and tofu up, base apply idempotent, a rule added and removed through Terraform, a refused document changes nothing, destroy forgets (R-APPLY-49, Q-APPLY-10; Q-API-1 for why it runs on the box) | TF (phase A, blocks `tf-*`, hostc only; run 222, 2026-11-11: 33 checks on hostc and 6 probes from cliw pass, two test flaws fixed after it) | | x | |
| The management API reached from a LAN client (R-API-8), refusals by scope (R-SEC-39, R-SEC-40), the 4 MiB body cap (R-SEC-35), header limits (R-SEC-36), hostile lease names (R-DNSN-12), the audit log (R-SEC-37), the daemon-path apply, and the Terraform provider run from the LAN | T (phase T, `rig-single-suite.yml`, the single-node lane: hostc as the DUT, clic as the LAN client; written, not yet run) | | x | |
| Network: renaming by MAC, addresses, default route, sysctls, modules, NIC tuning, secondary addresses, other network manager refused | D1 to D9 | x | x | x |
| Firewall behaviour: ssh/icmp/broadcast/invalid/spoofed/scan/flood, per-service lists | E1 to E12 | x | x (on the VIP) | x |
| NAT, forwards (tcp/udp/remap/bound), secondary WAN address, SNAT pin, `lan_to_wan deny`, flowtable, counters | F1 to F13 | x | x (SNAT pinned to the VIP, forwards on the VIP) | x (NAT behind the fake ISP: SW2) |
| Logging and monitoring: `dmz-drop:`, nflog, `conn drops`, `monitor on/off`, `fw counters` | G1 to G6 | x | x | |
| DHCP: pool, options, reservation, renew, release, history, reserve, disabled, exhaustion, lease expiry | H1 to H11 | x | x (Kea hot standby, lease survives failover) | x (client lease through the pair) |
| DNS front and resolver: names, PTR, recursion, DNSSEC, query log, flush, overrides live, lease names, killed daemons | I1 to I8, N1 to N11 | x | x (both nodes answer on the VIP after failover) | |
| Routing with bird: WAN, LAN, broken operator file | J1 to J3 | x | x (bird gate under HA: only the master announces) | |
| VPN: namespaces, policy matrix, `explain` parity, client isolation, internet egress, enrolment end to end, key rotation, PSK, site-to-site, BGP, isolated tunnel | K1 to K13 | x (phase C) | x (shared keys, endpoint on the VIP, re-handshake) | |
| IPv6: SLAAC, static, routed /64 per LAN, pinholes, 6in4 tunnel and broker update (the real broker only with `he: on`) | S0 to S5, T0 to T5, V.H* | x | x (tunnel follows the VIP: H.*) | refused by validation |
| VLAN and links: VLAN on a NIC, on a filtering bridge, virtual-link teardown | V1 to V13 | x (phase V) | | |
| HA itself: VIP failover under 5 s, session survival, preempt, Kea standby, `dmzctl ha status/failover/maintenance` | L-ha | | x | |
| Single-IP HA: one MAC and one address to the ISP, soft and hard failover, ARP and GARP counts, takeback modes, flap limit, HA-link cut, first-MAC-lock | SW0 to SW13 | | | x |
| `dmzctl` smoke: every command and `--help`, exit codes | M-status, M-conn, M-addr, M-fw, M-vpn | x | x | x |
| Performance and stability: iperf3, 50k connections, service restarts, 30 minute soak | P1 to P5 | x | | |

## 3. What is new for dmzd (ids `Z.*`)

The formula has no plan, confirm, rollback timer or boot recovery, and dmzd fixes four defects of its apply engine (Q-APPLY-8). These get their own checks; each
runs in the phase named and counts as part of parity for that phase.

| Id | Check | Mode / phase | Pass when |
|---|---|---|---|
| Z1 | `dmzctl apply --check` on a clean node lists the files, units and handlers of the first apply; the real apply then changes exactly those | S, A | the two lists are equal |
| Z2 | the second apply reports zero changes (R-APPLY-47) with the Go engine, on every node of every phase that applies | all | `changed=0` equivalent |
| Z3 | a plan made before a hand edit of a planned file is refused with the changed fact named (R-APPLY-51) | S, A | refused, file untouched |
| Z4 | the rollback timer: an apply is made with a short window and not confirmed; the node returns to the previous state (files, units) and CI stays reachable | S, D | state equal to the snapshot; replaces the formula's harness-only A8 with dmzd's own timer as well |
| Z5 | an apply that would delete the management link is refused; with `--force-network` it runs from the console only (never on the rig) | S, A | refused with the specified text |
| Z6 | Q-APPLY-8 (1): turning `ha.wan.shared` off stops and disables `dmz-ha-guard`; (2) a removed network file reloads networkd and a removed timer is disabled; (3) a validate failure part-way still runs the handlers of the installed files; (4) the VPN unit template goes with the last namespace | W to H transition, A, C | each as stated |
| Z7 | boot recovery: an apply is left unconfirmed, the node reboots, dmzd rolls back at start (Q-APPLY-3) | S, E | rolled back; needs the owner's go (reboot) |
| Z8 | the programs the units call are dmzd's: `dmz-vpn`, `dmz-ha-guard`, `dmz-he-update` run from `/usr/bin`; no Python on the node is needed for dmzd | all | units active, no Python process of the formula |
| Z9 | each row of `docs/dev/DEVIATIONS.md` that is visible on the rig has a check (status with a missing tool, `dmz-setup --edit` keeping keys, `explain` without a NAT line) | S | as the row says |
| Z10 | the package: the node installs the dmzd package (`pacman -U`) and the base dependencies come with it (`docs/dev/DEPENDENCIES.md`) | all | `dmzctl --version` and `dmzctl status` run on a clean node |

## 4. Order of runs

Every run needs the owner's go (RIG-ACCESS.md: dry run first, one run at a time, `--confirmed` only for the runs that need it). A stage is green when it passes
twice in a row with a clean restore between runs.

| # | Run | Proves | Needs |
|---|---|---|---|
| 0 | tier 0 to 2 green on a clean checkout (`make check`, `DMZ_DIFF_FULL=1`, the lab tests) | nothing is wrong that a laptop can find | none |
| 1 | `rig-inventory` (read only) | the six nodes are as RIG-NETWORK.md says | go |
| 2 | provision: the dmzd package and its base dependencies on all six nodes (Z10) | the install path | go (changes the nodes) |
| 3 | phase A on hosta + hostc (mode S: apply, network, firewall, NAT, DHCP, DNS, logging, perf) with Z1, Z2, Z3, Z5, Z9 | the core | go |
| 4 | phase D (A8 and Z4) | both rollback timers | go |
| 5 | phase V (VLAN) | links | go |
| 6 | phase C (VPN: enrolment, policy, `explain` parity, site-to-site, BGP, isolation) | the VPN stack | go |
| 7 | phase B (mode H) with Z2 | HA with two WAN addresses | go |
| 8 | phase W (mode W) with Z6 (1), Z8 | single-IP HA | go |
| 9 | phase E with Z7 (reboot, boot recovery); the reboot variants of SW6 and SW7 | boot behaviour | go for each reboot |
| 10 | `he: on` for the real 6in4 tunnel (V.H*, H.*) | IPv6 broker | go |
| 11 | the full list `A B C D V W` once more on the final build | parity | go |

Parity is reached when runs 3 to 8 and 11 are green with the same ids and counts as the formula's runs 114 to 116, plus all `Z.*` checks, and every row of
DEVIATIONS.md that the rig can see passes its check. The result lines (`TEST <phase>.<id> PASS|FAIL|ERROR|SKIP`) are compared to the formula's by id; the comparison
goes to `docs/RIG-RESULTS.md` (to be created with the first run).

## 5. How the build gets onto the nodes (the open point)

The formula's harness stages a copy of the formula (`bin/dmzctl` as Python, the Ansible role, `dmz/`) under `/var/lib/.../home`, runs `dmzctl` and
`ansible-playbook` from there with `DMZ_HOME`, and has the rig's switch in `group_vars/all.yml` (`dmz_manage_resolv_conf: false`). For dmzd:

- **Build.** The binaries come from the package of T12 (or a plain `go build` in a docker job: the nodes have no Go). One tarball per run, version-stamped.
- **Stage.** `stage_home()` puts the dmzd binaries where it puts `bin/` today and `dmzctl()` runs the binary instead of `sys.executable bin/dmzctl`. The rig switch
  is `DMZ_APPLY_VARS=dmz_manage_resolv_conf=false` (implemented: `dmzctl apply -e VAR=VALUE` and `$DMZ_APPLY_VARS`, the names of R-APPLY-2).
- **Where the harness and the workflows live** (one rig lock, one place) is the decision **Q-RIG-2**; nothing is changed in the formula until it is answered.
- **Units.** The plan's units call `/usr/bin/dmz-vpn`, `/usr/bin/dmz-ha-guard`, `/usr/bin/dmzctl`; the package puts them there.

## 6. Not covered by the rig (and why)

- Several LAN zones, and multi-zone HA: needs a second LAN NIC (`ens21`) on a DUT and its client (RIG-NETWORK.md); tier 0 to 2 only until then.
- A real switch, bonding, LACP, real trunks, NIC offloads: bare metal only; not run on the rig.
- IPv6 on the shared WAN (refused by validation), a real ISP modem or ONT.
- Cross-host placement of the VMs (all six are on one Proxmox host today; SW0 and phase W are to be re-run when they move).
- G4 (`nflog_rate` burst) and I3 (DNSSEC against the internet roots): not automated in the formula either.
