# The rig: nodes, CI agents, addresses, interfaces

Copied from `../dmz-formula` on 2026-10-27 so this repo stays in step. The source of truth is
`../dmz-formula/tests/rig/network.json` and `docs/ci/TEST-PLAN.md` sections 1.1 to 1.7; if they
differ from this file, they win. Access to CI: `docs/ci/RIG-ACCESS.md`.

## Nodes and CI agents

Six Proxmox VMs, each with a host-mode Forgejo runner (root, systemd unit), reached only through
Forgejo Actions on `https://git.ashbyte.com`, repo `Firewallers/linux-dmzctl`. No SSH from here.

| Node | Role | Runner |
|---|---|---|
| hosta | firewall (DUT) on isonet1; HA peer with hostb | active (2026-10-27) |
| hostb | firewall (DUT) on isonet1; HA peer with hosta | active |
| hostc | firewall (DUT) on isonet2, no HA | active |
| cli1 | LAN client on isonet1 (probes in netns `lan`) | active |
| cli3 | second LAN client on isonet1 (rig1-cli2; split-ha proof, Q-HA-48: takes its address by DHCP, so its slice shows) | active (2026-12-11) |
| cli2 | LAN client on isonet2 (probes in netns `lan`) | active |
| cliw | orchestrator (barrier coordinator), WAN peer, road-warrior origin, fake ISP gateway for phase W | active |

Hostnames: `dmz-test<node>.ashbyte.com` for hosta, hostb, hostc; `dmz-<node>.ashbyte.com` for
cli1, cli2, cliw. Inventory run 121 (2026-10-27) found all six reachable, no failed units.

## Host names (renamed 2026-11-17)

Owner, 2026-11-17: the CI hosts were renamed because of the growing quantity. The addresses and MACs did not change (checked from the network and the logs, not by contacting the runners). The names are `rig<N>-<role>`: `hosta`/`hostb`/`host` firewalls, `cli` the LAN client, `isp` the coordinator and fake-internet side. The **short label** in the right column is what the rest of the rig still uses (Loki's `host` label, the suites' logical node names, the runner labels as far as they are known): `tools/alloy-add.sh` and `tools/ci-setup.sh` map every new name to it (`rig_label()`), and also accept the old `dmz-test...` and `dmz-...` names.

| New host name | Short label | Old host name | Address (`ens18`) | Rig |
|---|---|---|---|---|
| rig1-hosta | hosta | dmz-testhosta | 10.77.5.160 | rig 1 (HA pair) |
| rig1-hostb | hostb | dmz-testhostb | 10.77.5.161 | rig 1 |
| rig2-host | hostc | dmz-testhostc | 10.77.5.162 | rig 2 (single node) |
| rig1-cli | cli1 | dmz-cli1 | 10.77.5.163 | rig 1 client |
| rig1-cli2 | cli3 | | 10.77.5.171 | rig 1 second client (owner, 2026-12-11; `cli2` is rig 2's client, so the short label is `cli3`) |
| rig2-cli | cli2 | dmz-cli2 | 10.77.5.164 | rig 2 client |
| rig1-isp | cliw | dmz-cliw | 10.77.5.165 | rig 1 coordinator ("internet") |
| rig2-isp | clic | dmz-clic | 10.77.5.175 | rig 2 coordinator and WAN-side simulator for hostc (renamed from `rig2-cli`, which it logged by mistake, on 2026-11-17) |
| rig-sa-a / rig-sa-b | sa-a / sa-b | dmz-sa-a / dmz-sa-b | 10.77.9.160 / .161 | rig SA (shared-WAN pair) |
| rig-sa-cli | sa-cli | dmz-sa-cli | 10.77.9.162 | rig SA client |
| rig-sa-isp | sa-isp | dmz-sa-isp | 10.77.9.163 | rig SA fake ISP and coordinator |
| rig-sa-isp2 | sa-isp2 | | 10.77.9.175 (ens18) | rig SA second fake ISP, for the multi-WAN block (R-MWAN-9, Q-RT-3); up 2026-12-19. `ens19` is on an isolated bridge (owner, 2026-12-19) shared only with a new NIC on rig-sa-a and rig-sa-b (the second WAN); on it isp2 is `100.64.78.1/24` and leases one address, `100.64.78.10`, as phase W's ISP does on 100.64.77.0/24. 10.77.9.176 was its first address on ens19 and is no longer used. Added to `tests/rig/sa/network.json` with the block that uses it |
| rig1b-hosta / rig1b-hostb | hosta-2 / hostb-2 | dmz-testhosta-2 / dmz-testhostb-2 | 10.77.5.180 / .181 | rig 1b (second HA pair) |
| rig1b-cli, rig1b-isp | cli1-2, cliw-2 | | 10.77.5.183, .185 | rig 1b client and coordinator (exist, 2026-11-25) |
| rig-fedora-1a / -1b / -cli / -isp | fed-1a / fed-1b / fed-cli / fed-isp | | 10.77.9.172 / .171 / .180 / .173 | rig-fedora (dmzd on Fedora; Q-FED-1..7, docs/dev/FEDORA-PLAN.md). Runner labels `rig-fed-1a`, `rig-fed-1b`, `rig-fed-cli`, `rig-fed-isp`; workflow `rig-fed-inventory.yml`, concurrency group `fed`. `ens18` common network (10.77.9.x), `ens19` isonet3, `ens20` isomesh on 1a and 1b (HA). First inventory 2026-12-01 (run 1068): Fedora Linux 45 Server, kernel 7.3.6, 2 CPUs, 1.9 GB, SELinux disabled, root runners; NetworkManager, firewalld and systemd-resolved active; **all four share one machine-id** (clones: regenerate before networkd DHCP or HA); fed-isp reported only ens18. Inventory run 1502 (2026-12-10): the four machine-ids now differ; ens18 joins all four, ens19 joins 1a, 1b and cli, ens20 joins 1a and 1b only. **The pair** (`rig-fed-pair.yml`, tests/rig/fed_pair.py): WAN VIP 10.77.9.174 (checked free with `arping -D` before each run), LAN VIP 192.168.93.1, node LAN .2 (1a) and .3 (1b), HA link 10.254.93.1/30 and .2, VRRP id 93 (rig-sa's pair runs VRRP on the same segment). rig-fed-1b boots SELinux enforcing (owner, 2026-12-10) |
| rig-deb-a / -b / -cli / -isp | deb-a / deb-b / deb-cli / deb-isp | | 10.77.9.41 / .42 / .43 / .40 | rig-deb (dmzd on Debian 13; Q-PKG-9). The host name is the runner label and Loki's `host` (topology `debian`, roles: a and b dut, cli client, isp wan); workflow `rig-deb-inventory.yml`, concurrency group `deb`. Packages: `tools/ci-setup.sh` (apt, Debian names); logs: `tools/alloy-add.sh --install-upstream --loki-url URL` (required here). First inventory 2026-12-15 (run 1724, all four ok): Debian GNU/Linux 13 (trixie), kernel 6.12.121+deb13-amd64, KVM, 2 CPUs, 3.9 GB, root runners; btrfs root, kernel console on ttyS0 and tty0; addresses by dhcpcd (systemd-networkd not running, no systemd-resolved); NTP synchronized, chronyd inactive. `ens18` common network (10.77.9.x, MTU 9100) joins all four, `ens19` joins a, b and cli, `ens20` joins a and b only (HA); deb-isp has only ens18. The collector read no `/etc/machine-id` on any of the four; regenerated, and inventory run 1725 (2026-12-15) shows four different machine-ids |

**Runner labels (owner, 2026-11-17): every label now equals the host name** (`rig1-hosta`, `rig2-isp`, `rig-sa-a` ...). The suites keep the logical names (hosta, cli1, cliw, clic ...) in their stories, profiles, `rig.json` and test ids; `tests/rig/rignames.py` converts, `rigprofile.label()` gives the `runs-on` of the generated workflows, and the hand-written workflows list `{node: <logical>, label: <runner label>}` pairs. Loki: `host` is the new name, the new label `node` is the logical name (an old query `{host="hosta"}` is now `{node="hosta"}`).

## Addresses

Client net `10.77.5.0/24` (shared L2, runner and management path; gateway `10.77.5.1`).
DNS, in this order: `172.16.77.11`, `172.16.77.21`, `172.16.77.22` (internal only, no public
fallback). The DHCP range is `10.77.5.50-150`; every rig node is static outside it.

| Node | `ens18` (client net, WAN of a DUT) | `ens19` | `ens20` |
|---|---|---|---|
| hosta | `10.77.5.160/24` | isonet1 `192.168.17.11/24` | isomesh `10.254.0.1/30` |
| hostb | `10.77.5.161/24` | isonet1 `192.168.17.12/24` | isomesh `10.254.0.2/30` |
| hostc | `10.77.5.162/24` | isonet2 `192.168.88.11/24` | none |
| cli1 | `10.77.5.163/24` | isonet1 `192.168.17.21/24` | none |
| cli3 (rig1-cli2) | `10.77.5.171/24` | isonet1, **DHCP** from the DUT (no static address: the lease names the slice, Q-HA-48) | isonet3 (owner, 2026-12-11; the rig-1 DUTs list no isonet3 NIC here, so nothing on rig 1 uses it yet) |
| cli2 | `10.77.5.164/24` | isonet2 `192.168.88.21/24` | none |
| cliw | `10.77.5.165/24` | none | none |
| clic | `10.77.5.175/24` (control; the coordinator and the WAN-side simulator for hostc, same L2 as hostc's `ens18`) | isonet2 `192.168.88.22/24` (owner, 2026-11-12: `ens19` is the testing network, address confirmed, VLAN-capable; no test uses it) | none |

- Roles of rig-2 (owner, 2026-11-13): "hostc: single node; cli2: single node client / tf lan client; clic: external coordinator/wan-side similator"; "clic is the coordinator for hostc";
  "hostc/cli2 - ens19 should be able to carry tagged traffic"; "yes" to a VLAN test on hostc/cli2; "isonet2 has no objective use at this point that is designed into tests. If you want to use it, you can."
  | Node | Role in the single-node lane |
  |---|---|
  | hostc | the DUT (single node); its LAN is isonet2 `192.168.88.1/24`, or VLAN 20 on `ens19` in phase U |
  | cli2 | the LAN client (`ens19` `192.168.88.21/24`; tagged on VLAN 20 in phase U) and the Terraform/API LAN client of phase T |
  | clic | runs the coordinator (the suites' logical role `cliw`) and is the WAN-side simulator on the control network, the same L2 as hostc's `ens18`: it probes the WAN address (the API port is closed, a Terraform-changed WAN service) and is the "internet" of phase U. Its `ens19` has no test use. |
  The lane is `rig-single-suite.yml` (profile `tests/rig/single/network.json`, `DMZ_RIG_PROFILE=single`; phases T and U). Phase T: the API listener on `192.168.88.1:8443` (`api` in `lan_to_local`, R-API-8)
  reached from cli2, with clic probing the WAN side. Phase U (`tests/rig/suite_u.py`): the VLAN scenario of phase V on `ens19` of hostc and cli2. Both phases are dispatchable only through this workflow
  (`suite.py` refuses them on any other profile). Its concurrency group is `rig` (hostc and cli2 are rig-2's), so Forgejo queues it behind every rig-1/rig-2 run, and `ci_run.py` counts it busy for both
  groups. rig-1 phases that need hosta too (A, C, N in `rig-suite.yml`) keep cliw as their coordinator: one run has one coordinator, and cliw is rig-1's.
- HA VIP (WAN): `10.77.5.170/24`, reserved. Spares `10.77.5.166-169` (WAN aliases for DUT tests).
- `.1` on each isonet is left for the DUT (`192.168.17.1/24`, `192.168.88.1/24`); DUT pool
  `.100-.199`, reservation `.50`.
- Phase W fake ISP (on cliw, netns `isp`): `100.64.77.1/24`, one-address DHCP `100.64.77.10`.

## Rig 1b: a second HA pair (assigned 2026-11-17)

Owner, 2026-11-17: "the new nodes for rig1 will be dmz-testhosta-2 and dmz-testhostb-2 - it should follow the other conventions we have used." A copy of rig 1's pair, at **+20** on the last octet of the client net, so the block `.180-.190` mirrors `.160-.170`. Checked free on 2026-11-17 (no answer from this machine, which is on the same L2). The management address is `ens18`.

| Node | Hostname | Runner label | `ens18` (management, WAN of the DUT) | `ens19` | `ens20` | `ens21` |
|---|---|---|---|---|---|---|
| hosta-2 | `dmz-testhosta-2.ashbyte.com` | `hosta-2` | **`10.77.5.180/24`** | isonet1 | isomesh (HA link) | isonet3 |
| hostb-2 | `dmz-testhostb-2.ashbyte.com` | `hostb-2` | **`10.77.5.181/24`** | isonet1 | isomesh (HA link) | isonet3 |
| rig1b-cli | | `rig1b-cli` | common network | isonet1 | isonet3 | |
| rig1b-isp | | `rig1b-isp` | common network | | | |

NICs as the owner gave them on 2026-11-25. **Every isonet and isomesh bridge is local to its Proxmox host, and rig 1, rig 1b and rig SA run on separate hosts**, so rig 1b's isonet1 and isomesh are not rig 1's: a rig 1b pair on its isonet1 cannot reach rig 1's LAN or HA link. Only `ens18`, the common network, is shared. The flows use `ens19` (isonet1) as the LAN and `ens20` as the HA link; isonet3 is a second LAN segment on the pair and its client. The addresses below were planned on 2026-11-17 for an isonet3 LAN and an isomesh2 link; read them as the address plan, not the wiring.

**Observed 2026-11-27 (contradicts the sentence above; the owner to check the Proxmox bridges):** with rig 1 running perf run 884, rig 1b's `ens19` (isonet1) took DHCP leases whose router and DNS were 10.50.17.1, hosta's LAN address, and rig 1b's takeover test (runs 889, 890) ran its competing dnsmasq on that segment. Until the bridges are confirmed separate, `tests/rig/ci_run.py` refuses a rig 1b dispatch beside any rig 1 run, and the reverse. Serialising is not enough: in run 924 (rig 1 idle) both rig 1b nodes still started with a second default route, `192.168.17.1` on `ens19`: rig 1's LAN VIP, from a lease taken during an earlier rig 1 run. The takeover's reachability checks compare against that state (T1.take1, T1.rollback, T1/T2.end.reachable failed). The bridge separation is the fix; nothing in the harness can make the leak harmless.

| Node | LAN address (plan) | HA link address (plan) |
|---|---|---|
| hosta-2 | `192.168.18.11/24` | `10.254.0.5/30` |
| hostb-2 | `192.168.18.12/24` | `10.254.0.6/30` |

In the same block: `.183` cli1-2 (rig1b-cli), `.185` cliw-2 (rig1b-isp), `.186-.189` spares (WAN aliases), **`.190` the pair's WAN VIP**. Gateway `10.77.5.1`, DNS as above. `ens18` is on `vmbr1` tag 775 like every node; The pair's segments are on its own Proxmox host (above), so its LAN VIP and HA link cannot collide with rig 1's whatever addresses they use. Nothing in the repository uses `192.168.18.0/24` or `10.254.0.4/30`. The DNS names for the two hostnames are not created by this document.

**Self-healing (rig-netheal, 2026-11-25).** Every DUT node (rig 1 and 2 through `suitelib.DUT.prepare`, rig 1b through the first step of each `rig-1b-*` workflow, or by hand as root: `python3 tests/rig/netheal.py install`) runs `rig-netheal.timer` every 2 minutes. It puts back `default via 10.77.5.1` when the node has had no IPv4 default route for 10 minutes, never while `rig-deadman.timer` or `dmz-takeover-rollback.timer` is armed or a suite, flow or playbook runs, and never when another default route exists; it also flushes neighbours when CI is unreachable and restarts an idle runner that cannot poll. Every action is in `/var/lib/dmz-rig/netheal.log` (shipped to Loki); a `RESTORED` line means a node lost its route outside a test. Rig 1b lost its default route this way repeatedly (last 2026-11-24, both nodes) and needed the console each time.

**DHCP on rig 1b's `ens19` (2026-11-25).** Both nodes ran a DHCP client on `ens19` and took leases there from 192.168.17.1 and .2 and from 10.50.17.2 (rig-1-style test addresses) on 2026-11-24 and 25, so something on rig 1b's own isonet1 served DHCP while no rig 1b job ran. Not yet explained. A DUT's LAN NIC should run no DHCP client: a lease's default route on `ens19` hides a lost `ens18` route until the lease ends.

## Network certification (2026-11-17, run 537)

`rig-netcert.yml` (tests/rig/netcert.py, segments in tests/rig/netcert.json; about 5 minutes; run it only when the rigs are quiet) proves that nodes talk on their private NICs and that VLANs work on those links. Run 537, 10 nodes, 8 segments (rig 1: isonet1, vlantrunk, isomesh; rig 2: isonet2; rig SA: lan, HA link; rig 1b: isonet3, isomesh2): **196 checks passed, 0 failed.** Every segment passed plain connectivity in both directions, a 1500-byte frame, VLANs 10 and 20, a full inner-1496 VLAN frame and the tag isolation (VLAN 40 to a peer on VLAN 50 in the same subnet: 0 answers). Information only: **VLAN 30 also passes everywhere** (the bridges are not limited to VLANs 10 and 20) and **an inner 1500-byte VLAN frame passes** (the NICs carry 1504). The management NIC `ens18` is never touched. Not covered: hostc and cli2 show no dedicated trunk NIC yet (only `ens18`, `ens19`), so the single node is certified on `ens19` only.

## Hurricane Electric on the rigs (2026-11-17)

Tunnel 1 (`DMZ_RIG_HE`) is on rig 1 (hosta, hostb, the VIP); tunnel 2 (`DMZ_RIG_HE_SA`) is on rig SA (sa-a, sa-b). Both are exercised by phase M with `he: on` (run 570: 101 checks, 0 failed: sa-cli and cli1 got addresses from the real routed /64s, and the ICMP harness reached the sa pinhole `2001:470:1f19:32d::50` 5 of 5), and tunnel 1 by phase B with `he: on` (run 542). **Rig 1b has no HE tunnel and cannot run HE phases: it has no IPv6 uplink** (owner, 2026-11-17); the `he` option is not meant for it. The values live in the Forgejo variables `DMZ_RIG_HE` and `DMZ_RIG_HE_SA` and the secrets `DMZ_RIG_HE_UPDATE_KEY` and `DMZ_RIG_HE_SA_UPDATE_KEY` (docs/ci/RIG-ACCESS.md); the workflow `he-secrets-check` validates all four in about a minute without printing a value.

## Network layout

- `ens18` = WAN of every firewall and the runner/SSH path. Proxmox: `vmbr1` tag 775 (VLAN-aware
  bridge), no per-NIC firewall, so no MAC filter.
- `ens19` = LAN (`lan0`): isonet1 (hosta, hostb, cli1) and isonet2 (hostc, cli2). Plain bridges,
  no DHCP until the DUT provides it. Tagged frames pass, so the VLAN gate runs on isonet1.
- `ens20` = isomesh, the HA link between hosta and hostb only (plain bridge).
- All VMs are on one Proxmox host today; the user plans to spread them across hosts after phase W,
  and SW0 and phase W must then be re-run.
- cli1 and cli2 are dual-homed: `ens18` for management, `ens19` moved into netns `lan`.
  cliw has `ens18` only.
- Never route cliw or cli control traffic through a test tunnel (it wedged cli2 once).

## The `/etc/hosts` entry for the CI server (a quirk of the rigs)

A node may need `10.77.0.156 git.ashbyte.com` in its own `/etc/hosts`: without it the name can resolve to a public address that is not the CI server, and the node's runner is lost until
someone is at its console (rig-sa-a and rig-sa-b, run 1770, report-143). Owner, 2026-12-16: it is an architectural quirk, kept on the node, not written by every test run. dmzd keeps such
an entry (R-CFG-64) and the suites' rollback puts `/etc/hosts` and `/etc/hostname` back. A node that is installed again needs it again.

## Reminder: which nodes need additional interfaces

Confirmed from the repo docs:

| Node | Has | Extra NIC needed |
|---|---|---|
| hosta, hostb | `ens18`, `ens19`, `ens20` | no: the third NIC (`ens20`, isomesh) for HA already exists |
| hostc | `ens18`, `ens19` | **yes, if hostc is ever to join HA** (it has no HA link today); otherwise no |
| cli1, cli2 | `ens18`, `ens19` | no |
| cliw | `ens18` only | no today; phase W uses a macvlan on `ens18`, not a NIC |

The test plan says HA needs a third NIC (TEST-PLAN.md, "HA (needs a third NIC)"). That is the
`ens20` isomesh on hosta and hostb, and it is done. The VLAN gate needs no new NIC: it uses
`ens19` on isonet1 (hosta, hostb, cli1). Bare-metal-only items (bonding, LACP, real switch trunks,
NIC tuning) need four or more physical NICs per box and are not run on the rig.

**Open:** I found no written list of extra interfaces needed for the Go rebuild's multi-LAN or
multi-zone tests (the v2 documents). If dmzd needs more than one LAN per firewall on the rig, a
second LAN NIC (`ens21`) on the DUT and its client has to be added in Proxmox first; decide which
nodes before the suite for it is written.

## The VLAN trunk NICs (2026-10-29)

hosta and hostb `ens21`, cli1 `ens20` (rig.json network `vlantrunk`) are for tagged VLANs 10 and 20 only. The Proxmox port is broader than that (its untagged
side reaches the other rig networks, seen in inventory run 145), which was needed for the first VLAN tests; the tests must never use that untagged path.
Phase V's V12 checks that untagged DHCP and another VLAN id get no answer from the firewall; the VLAN gate creates only tagged devices.

## MTU: 1500 max on every node (owner, 2026-11-13)

Owner decision, 2026-11-13: "Let's fix all MTU's for all nodes to 1500 max."

The hypervisor hands every VM NIC an MTU of 9100. A large TLS ClientHello (about 1559 bytes) between hostc and cli2 over isonet2 was blackholed, so no rig NIC
(`ens18`, `ens19`, `ens20`, `ens21`, as present) may be above 1500. `tests/rig/netconf.py` (every profile's `network.json`: rig-1, sa, single, mesh, xrig) now writes:

- `MTUBytes=1500` in `[Link]` of every `10-rig-<nic>.network` it renders;
- `/etc/systemd/network/20-ethernet.network.d/10-rig-mtu.conf` (the same cap for NICs the plan does not list: a DHCP control NIC, the VLAN trunks);
- `/etc/systemd/network/10-rig-mtu.link` (`OriginalName=en*`, applied by udev at boot);
- `ip link set mtu 1500` on any `en*` NIC still above it, so a node needs no reboot.

It is idempotent (an unchanged node reports `N9 SKIP`; `--check` adds `K.mtu` and `K.mtufile.*`) and runs inside the existing guard (saved directory, 5 min rollback
timer, CI reachability check). Rendered DUT configs: rigcfg's `links:` ethernet entry (phase V/U trunk NIC) carries `mtu: 1500`; dmzd writes `MTUBytes` into
`10-dmz-link-*.link` and `.netdev` only from a link's `mtu:` key (`internal/render/network.go`), and nothing in dmzd raises it above the config value.
rig-inventory prints `WARN mtu` (finding A9, `tests/rig/mtucheck.py`) for any non-lo link above 1500; it never fails the run. Tunnel devices stay below 1500 (1480, 1420).
Path-MTU checks use a 1472-byte DF ping payload (a 1500-byte packet) that must pass.

## Time (Q-TIME-1, R-TIME-15)

The rig nodes have no guaranteed internet, so no rig node syncs from the pool: every schema 2 document the suites build sets `time.servers` to the coordinators
(`rigcfg.time_servers`, from the profiles' own coordinator entries: rig-1 lists cliw then clic, rig-2 clic then cliw, rig-sa sa-isp). The coordinators serve time from
`suite.py coord-start` (`tests/rig/rigtime.py`: chrony with the host's own upstream lines kept, `local stratum 8`, `allow` for the rig networks; `coord-stop` puts the
host's own file and unit state back; sa-isp does the same in phase M). A coordinator's clock itself comes from the host's own sync; `local stratum 8` is only the fallback.
The blocks are N.TM1..TM4 (`tests/rig/suite_tm.py`, plan in `tests/rig/TIME`).
