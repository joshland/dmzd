# INV-1: `systemd-networkd-wait-online` runs its full 120 s at boot and fails

- **Status:** watching
- **First seen:** 2026-11-29, the primary of the field pair
- **Promote to:** a bug report if a sighting on a dmzd node shows a link that dmzd manages holding up `network-online.target`; a decision record if
  the fix is a change of R-SW-45 (no wait-online drop-in on a single or VIP box)

## Sightings

| Date | Node | dmzd | What was seen |
|---|---|---|---|
| 2026-11-29 | primary of the field pair (VIP-HA), the first boot after `ha convert` | 2.0.32 | wait-online ran 120 s and failed (doctor AL-BOOT-1, AL-BOOT-4); `dmz-ddns-update` and `dmz-he-update` failed at boot (INV-2). The secondary of the same conversion was online 0.8 s after networkd. The owner counts it as noise of the conversion. |
| 2026-11-30 | both rig 1b nodes (hosta-2, hostb-2), after the owner's security updates and reboot (kernel 7.3.6-arch1-2) | **not running** (plain Arch: NICs `ens18`..`ens21`, systemd-resolved) | `systemd-networkd-wait-online.service` failed, the only failed unit; state `degraded`. Only `ens18` has an IPv4 address; `ens19`..`ens21` are up with link-local only. Rig run 1020 (rig-1b-probe). The owner does not know whether it is related. |
| 2026-12-01 | rig-sa nodes sa-a and sa-b (shared-ha), every rig-sa run of the 2026-11-30 campaign that ran doctor (M, F, G, P, Q, K, Z) | 2.0.48 | doctor AL-BOOT-4: `systemd-networkd-wait-online` failed at boot (also `dmz-he-update` in P) on sa-a and sa-b; no other check failed on those nodes. The stages with `he: off` and no doctor block were green. |

The rig 1b sighting is the distro alone: without dmzd, wait-online waits for every link a `.network` file matches, and links that never get a
routable address make it time out. That is guess (2) below without dmzd in the picture; it neither shows nor rules out the same on the field node.

## Leading guesses

1. **wan0 had no DHCP lease within 120 s.** On a dmzd box wan0 is the only link with `RequiredForOnline=routable` (`internal/render/network.go`,
   R-NET-3), and no wait-online drop-in exists on a single or VIP box (R-SW-45). Confirmed by: wan0 `configuring` until after the timeout in the
   networkd journal.
2. **A NIC not managed by dmzd, caught by a distro catch-all `.network`**, stuck in `configuring` (the R-NET-13 scan runs at apply only, not at
   boot). Confirmed by: `networkctl list` showing such a link `configuring` or `degraded`, and the `.network` file that matches it.

## Evidence wanted

From a slow boot of a dmzd node:

    journalctl -b -u systemd-networkd-wait-online -o short-monotonic
    networkctl list
    networkctl status wan0
    journalctl -b -u systemd-networkd -o short-monotonic | grep -E 'wan0|DHCPv4|Gained carrier|configuring|failed'
    systemd-analyze critical-chain network-online.target
    ls /etc/systemd/network /run/systemd/network /usr/lib/systemd/network

From a rig 1b node (a probe step could collect these): `networkctl list` and the `.network` files, to name the links wait-online waits for.

A second slow boot on a dmzd node, or one on another unit.

## Options if it is guess 1

Each needs a decision record: the update commands skip "no WAN address yet" instead of failing (INV-2); the daemon starts the HE update on a WAN
address as it does for ddns (R-DNS-30); a wait-online drop-in on the WAN link with a shorter timeout (against R-SW-45).
