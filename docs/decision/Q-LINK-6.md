---
id: Q-LINK-6
title: "dmzctl iftune: one command for every interface hardware setting (queues, offloads, checksums, rings, coalescing, ...)"
status: decided
raised: 2026-12-18
decided: 2026-12-18
decider: owner
blocks: []
spec: [docs/spec/cli.md, docs/spec/network.md, docs/spec/config.md]
related: [Q-LINK-5, Q-NET-11]
superseded_by:
kind:
---

# Q-LINK-6: dmzctl iftune: one command for every interface hardware setting

Decision: No iftune: `dmzctl ifconfig tune` and the `nic:` block (R-NET-16) are what the owner wanted; nothing changes.

## Question

Owner (2026-12-18), verbatim: "We also should have dmzctl iftune which lends itself to all of the interface features - queues, gro, tso,
cksum, etc." Today: the `nic:` block (R-NET-16, Q-LINK-5) on a declared ethernet link and under `performance` takes a fixed list (`gro`,
`gso`, `tso`, `lro`, `rx_checksum`, `tx_checksum`, `rx_vlan`, `tx_vlan`, `rx_udp_gro_forwarding`, `ring`); queues are one global
`performance.queues` (`ethtool -L combined`, R-NET-10); `dmzctl ifconfig tune DEV ...` is the runtime helper the `dmz-nic-tune` unit calls,
which records the NIC's own values and restores them. There is no admin command to see or change a NIC's settings.

## Proposal

**The command.** `dmzctl iftune` (bare: a table per NIC of what it supports, what it has, what dmzd sets and the outcome of the last set);
`iftune DEV` (one NIC in detail); `iftune DEV set KEY=VALUE...` and `iftune DEV reset [KEY...]` edit the `nic:` block of that link and apply
with the confirm window, so the setting is in the model and survives a reboot and a rollback (Q-LINK-5's restore stays). `--now` would be a
runtime-only try (restored at the next apply). `ifconfig tune` stays as the unit's helper, hidden.

**The keys**, grouped as ethtool groups them, each read before it is set and each with an outcome (R-NET-16's "neither a software fault nor
a silent failure"):

| Group | ethtool | Keys |
|---|---|---|
| Offloads | `-K` | today's nine, plus `ntuple`, `rxhash`, `hw_tc_offload`, `rx_gro_hw`, `rx_gro_list`, `tx_udp_segmentation`; a `[fixed]` feature is shown, never set |
| Queues | `-L` | `queues: {combined, rx, tx}` per link (performance.queues becomes its default) |
| Rings | `-G` | `ring: {rx, tx}` (today) |
| Coalescing | `-C` | `coalesce: {adaptive_rx, adaptive_tx, rx_usecs, tx_usecs, rx_frames, tx_frames}` |
| Flow control | `-A` | `pause: {autoneg, rx, tx}` |
| RSS | `-X` | `rss: {equal: N}` or a hash key/function; later |
| Energy | `--set-eee` | `eee: true/false` |
| Link | `-s` | `speed`, `duplex`, `autoneg`: last, they can take the link down |

## Options

- A. The proposal: the model is the truth; `iftune` is its front end; every group above, built in that order.
- B. A runtime-only `iftune` (no model; lost at reboot), like a friendlier ethtool.
- C. A, with an open key pass-through to `ethtool -K` for features not in the list.

## Recommendation

A. C would let an unknown feature in without a test, the way raw nftables would (Q-FW-21 answer 4). The link group (`speed`, `duplex`) only
with a refusal on the NIC that carries the admin's session, as `iface rename` refuses (R-CLI-113).

## Decision

Owner (2026-12-18), verbatim: "ok, dmzctl ifconfig tune is already what I wanted. We're good."

No new command and no new keys: `dmzctl ifconfig tune` and the `nic:` block of R-NET-16 stay as built. The proposal above is not built.

## Actions

- [x] Owner chose (2026-12-18): nothing to build.
