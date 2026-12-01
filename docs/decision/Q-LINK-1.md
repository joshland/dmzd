---
id: Q-LINK-1
title: "LLDP: lldpd or an agent in dmzd, listen only or advertise, and the key"
status: decided
raised: 2026-11-30
decided: 2026-11-30
decider: owner
blocks: [R-LINK-11, R-LINK-12, R-LINK-13, R-LINK-14]
spec: [docs/spec/network.md, docs/spec/config.md, docs/spec/doctor.md, docs/spec/cli.md]
related: [Q-ALERT-4]
superseded_by:
---

# Q-LINK-1: LLDP: lldpd or an agent in dmzd, listen only or advertise, and the key

Decision: C: systemd-networkd's own LLDP receiver (`LLDP=` in .network files, read with `networkctl lldp --json`); no extra package.

## Question

Owner, 2026-11-26: "for next-next let's add lldp support" (the field unit's WAN drops were the upstream switch's STP BPDUs). Started 2026-11-30. Which
agent receives LLDP, whether dmzd also sends, what the configuration key is, and what the admin sees. The pure parts (parser, differ, renderer) need none
of this and are built in `internal/lldp` (R-LINK-11 to R-LINK-13); the wiring waits here.

## Context

networkd is rendered with `LLDP=no`, `EmitLLDP=no` on the shared-WAN underlay (R-NET, R-SW). Nothing receives LLDP today, so the frames show as
`rx_dropped` and the admin cannot see which switch port a NIC is on, or notice a moved cable. Neighbour data is learned from an unauthenticated frame:
anything on the segment can send one.

## Options

Agent:
- A. `lldpd` (a packaged daemon), configured by dmzd, read with `lldpctl -f json`. Mature (LLDP, CDP optional, EDP), handles the multicast filter and
  the frame details; cost: one more package and daemon, a config file to render, and a C daemon parsing hostile frames as root on a firewall (it drops
  privileges and runs with a chroot, and has a CVE history).
- B. A small agent inside dmzd (raw socket, ethertype 0x88cc, TLV decode). No package, no new daemon, small attack surface if written in Go; cost: dmzd
  owns TLV parsing and the edge cases of each switch vendor, and needs a raw-socket capability (CAP_NET_RAW) for the daemon.
- C. systemd-networkd's own LLDP receiver (`LLDP=routers-only|yes`), read with `networkctl lldp`. No package; limited fields, no sending control beyond
  `EmitLLDP=`, and the output is not JSON.

Sending:
- S1. Listen only, always. Nothing is advertised.
- S2. Listen by default; advertise only where `advertise: true`, default off, never on the WAN port (an advertisement names the box, its version and its
  addresses to the provider's switch). A WAN port is refused at validation when `advertise` is set on it.

Key and package (applies to A or B alike):
- K1. `lldp: {enabled: false, advertise: false}` at the top level, with a per-link `lldp: {enabled, advertise}` override on `wan`, each `lan` zone and
  `ha.interface`. With A, the plan requests the `lldpd` package only when `enabled` anywhere (R-APPLY-43 already installs the plan's packages).
- K2. Only `lldp: true|false`, no per-link override.

Admin view:
- `dmzctl status lldp` (alias `links`): per NIC, the switch (system name, chassis id), port (id, description), VLAN, management address, age; no neighbour
  is shown as `no neighbour`.
- `dmzctl doctor` and an alert note when a neighbour's port or VLAN changes or disappears, and when an expected link has no neighbour (informational:
  many switches do not send LLDP). Alert ids in the ALERT-CATALOGUE when decided.
- Metrics: `dmz_lldp_neighbor` as an info series; the same data to `dmz-mcp`.

Privacy and security stance: neighbour data is untrusted display text, never used for a decision, a firewall rule or the plan; it is stripped of control
characters and bounded in length before it is shown. Listening on the WAN is allowed (it shows the provider's switch, which helps with drops like the
STP case). Nothing is advertised on the WAN, and with `advertise` the content is the hostname and the port name only, not the version or the addresses.

## Recommendation

A (lldpd), S2, K1, and the view above. lldpd is the tested receiver and its JSON is stable; the parser in `internal/lldp` isolates dmzd from it, so a
later switch to B changes only the collector. The package is requested only when `enabled` is set anywhere, so a box that does not use LLDP gains
nothing. Choose B instead if a further package on the firewall is unwelcome.

## Decision

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content"

For this record: "q-link-1: if systemd support lldp, let's use it". systemd-networkd supports LLDP (receive with `LLDP=`, sending with `EmitLLDP=`, read with `networkctl lldp`, which has `--json` since the systemd of the Arch package; checked on systemd 262 on 2026-11-30), so option C is chosen: no lldpd package and no agent in dmzd. Listen only by default; advertising stays per link and off on the WAN as recommended in this record. The parser of internal/lldp, written for `lldpctl -f json`, is adapted to `networkctl lldp --json`.

## Actions

- [ ] Wiring: the key (R-LINK-11 follows the answer), the plan's package, the lldpd configuration, `dmzctl status lldp`, doctor note, alert ids,
  metrics.
