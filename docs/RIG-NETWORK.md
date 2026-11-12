# The rig: nodes, CI agents, addresses, interfaces

Copied from `../dmz-formula` on 2026-10-27 so this repo stays in step. The source of truth is
`../dmz-formula/tests/rig/network.json` and `docs/TEST-PLAN.md` sections 1.1 to 1.7; if they
differ from this file, they win. Access to CI: `docs/RIG-ACCESS.md`.

## Nodes and CI agents

Six Proxmox VMs, each with a host-mode Forgejo runner (root, systemd unit), reached only through
Forgejo Actions on `https://git.ashbyte.com`, repo `Firewallers/linux-dmzctl`. No SSH from here.

| Node | Role | Runner |
|---|---|---|
| hosta | firewall (DUT) on isonet1; HA peer with hostb | active (2026-10-27) |
| hostb | firewall (DUT) on isonet1; HA peer with hosta | active |
| hostc | firewall (DUT) on isonet2, no HA | active |
| cli1 | LAN client on isonet1 (probes in netns `lan`) | active |
| cli2 | LAN client on isonet2 (probes in netns `lan`) | active |
| cliw | orchestrator (barrier coordinator), WAN peer, road-warrior origin, fake ISP gateway for phase W | active |

Hostnames: `dmz-test<node>.ashbyte.com` for hosta, hostb, hostc; `dmz-<node>.ashbyte.com` for
cli1, cli2, cliw. Inventory run 121 (2026-10-27) found all six reachable, no failed units.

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
| cli2 | `10.77.5.164/24` | isonet2 `192.168.88.21/24` | none |
| cliw | `10.77.5.165/24` | none | none |
| clic | `10.77.5.175/24` (control) | isonet2 `192.168.88.22/24` (owner, 2026-11-12: `ens19` is the testing network, address confirmed, VLAN-capable; the single-node lane assigns the address at run time and removes it at the end) | none |

- The single-node lane (phase T, `rig-single-suite.yml`, profile `tests/rig/single/network.json`): `clic` is the lane's controller, runs the coordinator (the role
  `cliw`) and is the LAN-side client on isonet2 (`ens19`, `192.168.88.22/24`; cli2 keeps `.21` and stays idle); the DUT is `hostc`, whose LAN address
  `192.168.88.1` carries the management API on tcp/8443 (`api` in `lan_to_local`, R-API-8). Nothing is tagged to clic. hostc and cli2 are shared with rig-2: the lane's
  concurrency group is `rig-single`, which Forgejo does not serialise against `rig`, so never dispatch it while a rig-2 phase runs.
- HA VIP (WAN): `10.77.5.170/24`, reserved. Spares `10.77.5.166-169` (WAN aliases for DUT tests).
- `.1` on each isonet is left for the DUT (`192.168.17.1/24`, `192.168.88.1/24`); DUT pool
  `.100-.199`, reservation `.50`.
- Phase W fake ISP (on cliw, netns `isp`): `100.64.77.1/24`, one-address DHCP `100.64.77.10`.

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
