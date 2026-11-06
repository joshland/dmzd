---
id: Q-MIG-2
title: "An OPNsense migrator: what it reads, what it writes, what it refuses to guess"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: []
related: [Q-MIG-1, Q-SEC-1]
superseded_by:
---

# Q-MIG-2: An OPNsense migrator: what it reads, what it writes, what it refuses to guess

## Question

Move an existing OPNsense firewall (single or CARP pair) to dmzd: `dmzctl migrate opnsense --in config.xml` reads the `config.xml` backup and writes a `gateway.yml`
plus a report. Two real exports are the first test data (`samples/opnsense-single`, `samples/opnsense-ha`, never committed: they hold keys and hashes).

## Context

An OPNsense backup is one XML file of roughly 600 KB to 4.6 MB. What dmzd can use is small: hostname and domain, interfaces (VLANs, static/DHCP addressing, the
`gif` HE tunnel), gateways, DHCP ranges and static maps, CARP virtual IPs and `hasync`, destination NAT (port forwards), outbound NAT, aliases (needed to resolve
rules), Unbound host overrides and upstream DNS. The rest (HAProxy, Nginx, IDS, ACME, WireGuard, OpenVPN, IPsec, FreeRADIUS, Quagga, Netflow, the 35-odd filter
rules per interface) has no v1 equivalent. The export names interfaces (`ix0_vlan427`, `vtnet1`), not MACs, and holds secrets (CARP passwords, keys, certificates,
user hashes).

## Options

- A: the migrator writes schema v1 only what maps with certainty, and reports everything else (what was skipped, why, what to do by hand).
- B: as A, and it also translates the filter rules into a best-effort `firewall.zones` / `inbound` set. Cost: a wrong guess opens a firewall; OPNsense rules are
  per interface, first-match, with aliases, groups and floating rules, and dmzd's v1 matrix is coarser.
- C: as A, but target schema v2 with the overlay and PD. Cost: nothing in the exports needs v2 yet.

## Recommendation

A, in steps. Rules for the first version:

1. Read-only and offline: it reads the XML, never touches the host. Output is `gateway.yml` (v1) and `migration-report.md`, both written to `--out DIR` (default
   `.`); the file is run through the same validator as `dmzctl validate`, and its errors are in the report.
2. **No secrets are copied.** CARP/hasync passwords, HE or DynDNS passwords, keys and certificates are never written. The YAML refers to `*_file` paths and the
   report says what to put there.
3. **Nothing is guessed.** A MAC address is not in the export: `--mac IFNAME=MAC` (repeatable) supplies them; a missing one is written as a visibly invalid
   placeholder and listed, so the output cannot be applied by accident. The same for the HA link (OPNsense's pfsync rides the LAN; dmzd wants a dedicated link).
4. Filter rules: only the shapes with an exact v1 meaning are mapped (LAN to any allow-all becomes `lan_to_wan: allow`; destination NAT with a single IPv4 target
   and resolvable ports becomes `port_forwards`). Every other rule is listed in the report with its interface, description and why it was not mapped; `firewall` is
   written default-deny.
5. HA: `--node a|b` picks the role; with CARP VIPs on the WAN and LAN it writes `ha.vip` and the node's own addresses (the export holds only the node's own).
6. Sections with no v1 meaning are listed by name with the number of items (WireGuard servers and peers are the first candidates for a later step).

## Decision

Owner (2026-11-05), verbatim: "your recommendations are good"

Option A stands: the migrator writes schema v1 for what v1 can say, offline, no secrets, no guessed MACs or rules, everything unmapped in the report. Routes, source-restricted forwards,
network SNAT and static ports are mapped once Q-FEAT-5, Q-FW-9 and Q-FW-10 are built, and those need schema v2: the migrator then writes v2 only when the output uses a v2 feature (a file
that needs none stays v1, so it also works on an older dmzd). The owner's earlier remark, "make schema v2 standard for everything, or explain it more clearly", is answered by docs/design/opnsense-migrator.md (what `schema_version` means) and is open as a direction for later.


## Actions

- [x] Implement option A in `internal/migrate/opnsense` and `dmzctl migrate opnsense` (1.21.0).
- [x] Requirement ids `R-MIG-n` in docs/design/opnsense-migrator.md; unit tests over synthetic XML, plus a test over `samples/` that skips when the files are absent.
