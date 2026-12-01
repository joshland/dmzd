---
id: Q-LINK-2
title: "The `lldp:` key, the networkd default (LLDP=yes, routers-only or off), and the golden diff"
status: decided
raised: 2026-11-30
decided: 2026-12-01
decider: owner
blocks: [R-LINK-14]
spec: [docs/spec/network.md, docs/spec/config.md, reference/gateway.schema.json, reference/golden]
related: [Q-LINK-1]
superseded_by:
---

# Q-LINK-2: The `lldp:` key, the networkd default, and the golden diff

Decision: K1, default off: `lldp: {enabled, advertise}` at top level and per link; no `LLDP=` line without the key; advertise on the WAN warns (AL-LINK-1).

## Question

[Q-LINK-1](Q-LINK-1.md) chose systemd-networkd's own LLDP support: nothing is installed, networkd receives with `LLDP=` and sends with `EmitLLDP=` in each
`.network` file, and `dmzctl status lldp` reads `networkctl lldp --json=short` (built, R-LINK-15). Today no rendered `.network` file sets `LLDP=` except the
shared-WAN underlay (`LLDP=no`, `EmitLLDP=no`, R-SW). What key switches reception on, and is it on or off in a config that does not mention it?

Adding a key needs a change to `reference/gateway.schema.json` and a golden change, both the owner's (CLAUDE.md, "Changing the goldens"); nothing has been
changed.

## Context

- `LLDP=` takes `no`, `yes`, `routers-only`. `routers-only` accepts only frames whose capabilities include router: a switch (capability `bridge`) is then hidden, and
  a switch's port is what the admin wants to see (the field unit's WAN drops were the upstream switch's STP frames). So `routers-only` would not serve the
  purpose; the choice is `yes` or off.
- `EmitLLDP=` takes `no`, `yes`, `nearest-bridge`, `non-tpmr-bridge`, `customer-bridge`. Sending names the box to the neighbour: off on the WAN (R-LINK-14).
- networkd reads a frame from an unauthenticated segment and parses it as the `systemd-network` user; the output is display text only (R-LINK-11 cleans it).
- I could not read the man pages on the development machine (not installed); the values above are from the systemd source as I know it and the shipped
  `.network` files (`LLDP=yes`, `EmitLLDP=customer-bridge`), and must be confirmed with `networkd` 255+ on the target distros before the render is built.

## Options

- K1. `lldp: {enabled: false, advertise: false}` at the top level, with a per-link `lldp: {enabled, advertise}` on `wan`, each `lan` zone and `ha.interface`;
  `advertise` refused on the WAN at validation. Default off.
- K2. Only `lldp: true|false` (receive on every physical NIC but never send), no per-link override.
- D-off. A config without the key renders no `LLDP=` line (as today).
- D-on. A config without the key renders `LLDP=yes` on every physical NIC `.network` and `EmitLLDP=no` is networkd's default.

## Recommendation

K1 with D-off: nothing changes for a config that does not ask, the key is the owner's switch, and `routers-only` is not offered (it hides switches). Rendering
`LLDP=yes` (receive) on a link whose `lldp.enabled` is true, `EmitLLDP=<nearest-bridge>` only where `advertise` is true; `LLDP=no`/`EmitLLDP=no` stay on the
shared-WAN underlay.

## Predicted golden diff

- With D-off (recommended): **no golden file changes** while no example sets `lldp:`. The proof is a new example (the owner's `reference/examples/`) with
  `lldp: {enabled: true}` on the wan and one lan, and its goldens: the physical NIC `.network` files gain `LLDP=yes` in `[Network]`, after `Address=`/`Gateway=`,
  before `LinkLocalAddressing=` (placement to be fixed by the renderer and the test `TestNetwork_RLINK14_...`), and nothing else (no `.netdev`, no nft, no plan
  change except the file list).
- With D-on: `LLDP=yes` is added to every `.network` file that matches a physical NIC, and to no `.netdev`, `.link`, WireGuard, tunnel or VLAN file. From the
  current goldens (grep of `Name=`; the harness must confirm): `10-dmz-wan.network` in the 15 examples whose WAN is not a shared-WAN underlay (the 3 shared-WAN
  files already say `LLDP=no`), `10-dmz-lan.network` where `Name=` is a NIC (the 12 with `Name=lan0`; the `v20` ones are VLAN devices and `office` must be
  checked), `10-dmz-ha.network` (6), `10-dmz-link-*.network` of a plain NIC (`eth-a`, `eth-b`, `eth-x`, `trunk0` x3 = 6) and the member files of the bond (2). About
  40 files in 15 or 16 of the 18 golden directories; the exact list is whatever the renderer then produces, and the commit's `Golden review:` section names it.

## Decision

Owner (2026-12-01), verbatim: "q-link-2: yes, we want to manage listening and transmitting, K1 and D-Off"

K1 with D-off as recommended: `lldp: {enabled, advertise}` at the top level and per link (`wan`, each `lan` zone, `ha.interface`), `advertise` refused on the WAN, default off,
a config without the key renders no `LLDP=` line, so no golden file changes until an example sets `lldp:`. Schema: `reference/gateway.schema.json` is schema 1 only; the key is a schema 2 key and lives in dmzd's own `internal/config/schema_v2.json` (generated from `internal/sysctl/schema.go`), so no edit to reference/ was needed.

## Actions

- [ ] The schema key, validation (`advertise` refused on the WAN), the render of `LLDP=`/`EmitLLDP=`, `TestNetwork_RLINK14_...`, the example and its goldens, `docs/dev/GOLDEN-CHANGES.md`
  and DEVIATIONS rows, doctor note, alert ids (ALERT-CATALOGUE), metric `dmz_lldp_neighbor`.

- Note (2026-12-01): built (commit 0eb830e5, R-LINK-14): model, validator, render of wan/lan/ha `.network`, schema_v2 fragment, four named tests; no golden changes. Not done: `LLDP=` on declared `10-dmz-link-*` and bond members, doctor note, alert ids, metric `dmz_lldp_neighbor`, a proof example in reference/examples (owner's).

## Amendment (2026-12-01)

Owner, verbatim: "We should allow transmission on WAN, but it should create a persistent warning and an warning alert in prometheus. There are times when this is a legitimate process."

`advertise: true` on the WAN is no longer refused (R-LINK-14 changes). It renders `EmitLLDP=nearest-bridge` on the WAN `.network`, and while it is set dmzd raises a warning alert
(an engine alert exported as `dmz_alert_firing` and on `GET /v1/alerts`, so Prometheus can alert on it) and shows a persistent warning (`dmzctl doctor`, `dmzctl status`, the plan/apply warnings).
It is a *problem*-class warning that stays as long as the setting does; nothing acknowledges it away.
