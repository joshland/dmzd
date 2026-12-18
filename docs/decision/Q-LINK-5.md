---
id: Q-LINK-5
title: "Keys for a NIC's hardware features (GRO, TSO, checksums, rings, ...): where they live and how they are applied"
status: decided
raised: 2026-12-16
decided: 2026-12-16
decider: owner
blocks: []
spec: [docs/spec/network.md R-LINK-3, R-NET-10, reference/gateway.schema.json]
related: [Q-LINK-4]
superseded_by:
kind:
---

# Q-LINK-5: Keys for a NIC's hardware features (GRO, TSO, checksums, rings, ...): where they live and how they are applied

Decision: Keys on a declared ethernet link plus a performance default; a fixed on/off list; applied by dmz-nic-tune at every apply, restored on rollback.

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

Owner (2026-12-16), verbatim: "q-ink-5: 1a and 1c; 2: fixed list; 3: b (this gives us an advantage of allowing us to have a confirm rollback)"

- **Where:** a declared `ethernet` link takes the keys (beside `mtu`); `performance` takes the same keys as the default for every device
  `dmz-nic-tune` tunes (R-NET-10's device list); a link's own key wins.
- **Names:** the fixed list, each `on`/`off`, absent meaning "not set by dmzd"; `ring: {rx, tx}` as integers.
- **How:** `ethtool -K` and `-G` lines in `dmz-nic-tune.service`, which every apply that changes it restarts, and which runs at boot.
- **Confirm and rollback** (the owner's reason for B): an apply that changes a key is undone by the apply's rollback (R-APPLY-53) like any other file,
  and the NIC must follow. So the unit records each device's features and rings (`ethtool -k`, `ethtool -g`) the first time it runs on that device,
  in `/var/lib/dmz/nic-defaults/`, and sets every listed feature or ring size that the configuration no longer sets back to the recorded value. A key
  removed, or an apply rolled back, gives the NIC back what it had before dmzd touched it.

## Actions

- [x] Spec: R-NET-16 (keys, validation, the helper), R-NET-10 lines; schema; goldens through the harness (GOLDEN-CHANGES.md row) (2.1.99). The MTU stays in networkd (Q-LINK-4 C).
- [x] Tests that name the requirement (2.1.99). - [ ] `ethtool -k` check on the rig.
