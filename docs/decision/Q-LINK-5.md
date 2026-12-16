---
id: Q-LINK-5
title: "Keys for a NIC's hardware features (GRO, TSO, checksums, rings, ...): where they live and how they are applied"
status: open
raised: 2026-12-16
decided:
decider: owner
blocks: []
spec: [docs/spec/network.md R-LINK-3, R-NET-10, reference/gateway.schema.json]
related: [Q-LINK-4]
superseded_by:
kind:
---

# Q-LINK-5: Keys for a NIC's hardware features (GRO, TSO, checksums, rings, ...): where they live and how they are applied

Decision: Not decided.

## Question

Owner, 2026-12-16, verbatim: "We have flags for setting MTU correct?  We also need flags for setting features on interfaces - GRO, TSO, Checksums,
and other hardware features."

Today: `mtu` exists only on a declared link (`links:`, R-LINK-3, as `MTUBytes=` in the `.link`, applied at the next udev pass: Q-LINK-4). A NIC's
features are not configurable: `dmz-nic-tune.service` (R-NET-10) runs `ethtool -K <dev> rx-udp-gro-forwarding on` on the WAN and every LAN zone
device, and `ethtool -L <dev> combined N` when `performance.queues` is set. Nothing else.

## What to decide

1. **Where the keys live.** (a) On a declared `ethernet` link, beside `mtu` (a WAN or zone matched in place, `wan.match`, would need a declared link,
   as the rig stage does now); (b) also on the matched entries (`wan`, `lan`, zones); (c) a `performance.offload` default for every tuned device, with
   a per-link override.
2. **The vocabulary.** A fixed list, each `on`/`off`, absent meaning "the driver's default": `gro`, `gso`, `tso`, `lro`, `rx_checksum`, `tx_checksum`,
   `rx_vlan`, `tx_vlan`, `rx_udp_gro_forwarding` (today always on), plus `ring: {rx, tx}` and `queues` (today `performance.queues`). Raw ethtool
   feature names would be open-ended and not validatable.
3. **How they are applied.**
   - **A. systemd `.link` keys** (`GenericReceiveOffload=`, `TCPSegmentationOffload=`, `ReceiveChecksumOffload=`, `RxBufferSize=`, ...): native and
     typed, but applied only at the next udev pass, the MTU's problem (Q-LINK-4).
   - **B. `ethtool -K/-G` lines in `dmz-nic-tune.service`:** restarted by every apply that changes it, and at boot; applied now; best effort (`-`), so
     a NIC without the feature keeps working. A feature change resets some drivers (a link flap of a few seconds), once per change.
   - **C. Both:** `.link` for boot, `dmz-nic-tune` for the apply.

## Recommendation

1(a) with 1(c)'s default (one place for a box-wide choice, a link to override it); 2 the fixed list; 3 B: one mechanism that already runs at every
apply and at boot, consistent with what `performance.queues` and the UDP GRO line do today. If Q-LINK-4 is decided A or C, the MTU can move to the
same unit for the same reason.

## Decision

Not decided.

## Actions

- [ ] Spec: the keys (cfg/validation), R-NET-10 lines, R-LINK-3 if the MTU moves; schema; goldens through the harness (GOLDEN-CHANGES.md row).
- [ ] Tests that name the requirement; `ethtool -k` check on the bed and the rig.
