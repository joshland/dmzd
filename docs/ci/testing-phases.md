# Testing phases

The rig test phases in plain words.
A rig run is dispatched with `phases: <letters>`, for example `phases: H K; he: off`. The letters are history (they appear in test ids, specs and run logs); each has a short name too (`phases: ha vpn` is `phases: B C`; `python3 tests/rig/ci_run.py phases` prints the list, `tests/rig/phasenames.py` holds it). Dispatch turns names into letters, nothing on the runners changes. This page says what each one is. Times are measured on 1.40.x (2026-11-17), one run each, without queueing.
**Rig 1** = the HA pair hosta + hostb with client cli1. **Rig 2** = the single firewall hostc with client cli2. **Rig SA** = the HA pair that shares one WAN port. cliw is the "internet" (and the test coordinator).

| Letter (name) | In plain words | Where | What it proves | Time |
|---|---|---|---|---|
| **A** (`core`) | **Standalone firewall, everything** | rig 1 and 2 (one firewall each) | lifecycle, firewall rules, NAT, port forwards, DHCP, DNS, logging, `dmzctl`, performance | ~55 min |
| **B** (`ha`) | **HA pair failover** | rig 1 | VIP ownership, failover time, sessions survive, Kea hot standby | with C D V ~22 min |
| **C** (`vpn`) | **VPN** | rig 1 and 2 | road warriors, site-to-site tunnel, BGP against a fixture | (in the 22 min) |
| **D** (`deadman`) | **Network loss, dead-man timer** | rig 1 | a config that cuts the network rolls itself back | (in the 22 min) |
| **E** (`reboot`) | **Reboot comes back configured** | rig 1 (hostb) | a firewall comes back from a reboot with its config (reboots a node) | ~15 min |
| **F** (`soft`) | **Planned failover under load** | all rigs (the mesh) | both HA pairs fail over by command while six iperf3 flows run | ~25 min (with G) |
| **G** (`hard`) | **Violent failover under load** | all rigs | the same, but `kill -9` of dmzd, then a forced reboot of the master | (with F) |
| **H** (`bgpha`) | **BGP on the HA pair** | rig 1 and SA (the shared-WAN pair, 1.40.30) | both nodes speak BGP, the standby's path is longer, the role swap moves traffic, no session reset | ~13 min |
| **O** (`bgp4`) | **Four BGP peers in a routing zone** | rig 1 | the owner's OPNsense shape: four peers, a per-peer import filter (a leaked network is refused), the standby's path longer on every peer, a role change resets no session. Passed first time (run 586, 69 checks) | ~15 min |
| **WT** (`witness`) | **Lease witness** | rig SA only | `dmzd-witness` on sa-cli: running, both nodes reach it with the pair's key; the lease behaviour blocks are TODO skips until the owner's answers (written 2026-12-01, not yet run) | ~25 min est. |
| **I** (`pair`) | **2.0.x features, first real-pair evidence** | rig 1 and SA | NAT-leak guard through a failover, the pair CA and node certificates, DHCP sent to the VIP, `ha sync push` with the shared token, `firewall.local_ports`, LLDP (written 2026-12-01, not yet run) | ~55 min est. |
| **SP** (`split`) | **split-ha with published web servers** | rig 1, both clients | each slice's client and source address, TLS by name, Let's Encrypt on port 80, the proxy confined, reload, kill, failover and failback | ~20 min (estimate, not run yet) |
| **J** (`webbs`) | **webbs setup console** | rig 1 | two machines pair over IPv6, wrong codes, lock-out, the saved config validates | ~5 min |
| **K** (`storm`) | **DHCP and DNS storm** | rig 1 and SA | thousands of leases and queries at once: loss, latency, memory, reloads | ~40 min |
| **L** (`ll`) | **Link-local HA** | rig SA | the pair's signed heartbeat over IPv6 link-local | with W ~50 min |
| **M** (`mesh`) | **Three-site mesh** | all rigs | WireGuard mesh and two Hurricane Electric tunnels | ~5 min |
| **N** (`lan`) | **New features of 1.24+** | rig 1, 2, SA | DNS names for leases, NAT `from`/`to`/static ports, routes, time service, remote CLI | ~18 min |
| **P** (`perf`) | **Speed, tunnel accounting on** | all rigs | the standard three-client performance test | ~19 min (with Q) |
| **Q** (`perfoff`) | **Speed, tunnel accounting off** | all rigs | the same without accounting | (with P) |
| **R** (`recover`) | **Recovery without reboot** | rig 1 and SA | service and link events: how fast the pair recovers | ~20 min |
| **S** (`soak`) | **Torture and soak** | rig 1 or SA | hours of load, 50 000 held connections, floods, flap storm, failovers | 1 h 45 min torture, 2 h soak |
| **T** (`single`) | **Single-node lane** | rig 2 | API, Terraform, metrics, expiry (`--for`), BGP admission | ~12 min (with Y) |
| **U** (`vlan1`) | **VLAN on the single node** | rig 2 | tagged traffic on hostc | ~5 min |
| **V** (`vlanha`) | **VLAN on the HA node** | rig 1 | VLAN 20 on the trunk NIC | (in the 22 min) |
| **W** (`shared`) | **HA with one shared WAN port** | rig SA | the pair behind a fake ISP, one MAC and one lease | ~50 min (with L) |
| **X** (`xvpn`) | **Cross-rig VPN through a failover** | rig SA + rig 2 | site-to-site tunnel between two rigs, road warrior, failover under probes | ~8 min |
| **Y** (`bgp1`) | **BGP on the single node** | rig 2 | BGP to a core router and far networks, prefix limits, password refused | (with T) |
| **Z** (`cold`) | **Cold boots** | rig 1 | the standby and the primary reboot with the peer dark (reboots nodes, owner's go needed) | ~30 min |
| **IP** (`ipsec`) | **IPsec and WireGuard site-to-site, side by side** (planned, [R-IPSEC-20](../spec/ipsec.md)) | rig SA + rig 2 (cross-rig profile) | the same tunnel checks over both transports: reachability, namespace isolation, failover gap, rekey under load, reboot, and the performance set (throughput, CPU, latency, loss) | not built |

Groups that run together: `A` alone; `B C D V`; `W L`; `N K`; `T Y`; `H J`; `F G`; `P Q`. The mesh-class runs (M, X, F, G, P, Q) use every rig, so nothing else runs beside them.
