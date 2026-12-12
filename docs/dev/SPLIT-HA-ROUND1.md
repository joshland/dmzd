# split-ha, first round: keepalive-dmzd elects the slices

Plan of record for the first field round of split-ha (owner, 2026-12-11: "complete the first round of the split-ha since I have a direct field-unit
test location"). It turns the owner's decisions of 2026-12-11 into build steps: [Q-HA-49](../decision/Q-HA-49.md) (no node IPv4 on a live interface,
VIPs on the physical NIC, IPv6 link-local for the node's own traffic, the HA link stays; DHCP on in a zone means both nodes own a slice there; no
route through the peer) and [Q-HA-51](../decision/Q-HA-51.md) D (split-ha requires keepalive-dmzd, R-SPLIT-11). The spec is
[spec/split-ha.md](../spec/split-ha.md) and [spec/ha-elector.md](../spec/ha-elector.md); this file only orders the work and says what each step
proves.

## Where it starts

- Built: R-SPLIT-1 to R-SPLIT-8 with **keepalived** over the HA link (bed `tests/vm/flow.py S1`). Kea per slice, per-slice SNAT and two-way
  conntrack are elector-independent and stay.
- keepalive-dmzd exists as the pure state machine `internal/ha/elector` (simulator, 5000 seeds clean) and the lab host `tests/elector/labd`
  (netlink VIPs with lifetimes, device-bound sockets, signed frames; lab scenarios in docs/dev/ELECTOR-LAB.md). No production host, R-ELECT-27
  is the only built requirement.
- In split-ha the guard does not run (R-SPLIT-4 gap).

## Steps

Each step ends with `make check`, its proof, and a commit. Takeover and HA bring-up changes run on the local KVM bed before a rig or the field.

**Progress (2026-12-12).** Step 2 is done (c994b861, 2.1.80). Step 1 and the address part of step 5 are done in 2.1.83: R-SPLIT-12 (the `network` key of Q-HA-58 B, networkd with the fixed link-local and an on-link WAN default route, conntrackd, Kea retrying without end with option 54 per slice; Kea needs no re-detect signal, tried in a namespace) and R-SPLIT-13; BGP is refused in split. The source address needs no host action either: the on-link default route lets the kernel pick the held WAN VIP. Open: step 3, step 4, the nft part of step 5 (UDP 7946 from fe80::/10), step 6 (the bed already runs S1 with keepalived on the new address model), step 7. Steps 3 and 4 are done in 2.1.84 (R-SPLIT-11): the host already ran one election per slice (step 3 is the host of step 2 configured per slice); `dmz-ha-guard` runs it in split mode (`internal/haguardd/split.go`), keepalived is neither rendered nor installed, nft admits the frames on each LAN zone (the nft half of step 5), and bed S1 runs on the elector with the forged-frame and kill -9 checks (step 6, 23 of 23; the 300 s hold-down failback is not run on the bed). Step 7: the field checklist is [../admin/SPLIT-HA-FIELD.md](../admin/SPLIT-HA-FIELD.md).

| # | Step | Requirements | Proof |
|---|---|---|---|
| 1 | **Spec and validation for Q-HA-49.** No node IPv4 address on a live interface in split mode (refused); a fixed link-local address per node and live interface (rendered); DHCP on in a zone means each node owns a slice with a VIP there; every slice has a WAN VIP; BIRD, VPN site peers and IPv6 VIPs refused in split for this round (R-SPLIT-10). | R-SPLIT-1, R-SPLIT-2, new R-SPLIT-12 to 14 | table tests naming the ids; the two split testdata documents rewritten to the model |
| 2 | **The production elector host** in `internal/ha/elector/host`: rtnetlink address add/remove with the deadline lifetime (R-ELECT-13), gratuitous ARP from an AF_PACKET socket (R-ELECT-15), carrier from link events (R-ELECT-16), one socket per path bound to its device (R-ELECT-21), signed frames with the sync key and replay window, frames drained before each tick. Standard library only (`syscall`), as labd. | R-ELECT-12, 13, 15, 16, 21 | unit tests with a fake kernel; a no-root namespace test (unshare) for netlink and ARP |
| 3 | **One election per slice.** Every frame names its election; each node runs one `Machine` per slice over the same paths, priority 150 for the slices it owns and 100 for the rest; preemption after the 300 s hold-down (Q-HA-48). | R-ELECT-5 to 9, R-SPLIT-11 | simulator: two slices, the partition and starvation scenarios, no slice with two holders |
| 4 | **The guard in split mode**: `dmz-ha-guard` runs the elections (heartbeat on the HA link and on each live interface's link-local, R-ELECT-17), reads maintenance and the WAN check (R-ELECT-18), drives `notify.sh <slice> <STATE>` and the state files unchanged (R-ELECT-19). No keepalived in split mode: not rendered, not installed, disabled. | R-ELECT-17 to 19, R-SPLIT-4 rewritten | guard tests; `dmzctl ha status` shows each slice's elector (R-ELECT-20, R-SPLIT-8) |
| 5 | **Rendering**: networkd gives a live interface no IPv4 address and the fixed link-local; nft admits the elector's UDP 7946 from `fe80::/10` only on the HA link and the live interfaces, rate-limited; the default route and the node's own IPv4 source follow the held WAN VIP (set by the host with the VIP, removed with it); Kea is told to re-detect its sockets when a VIP arrives. | R-SPLIT-12 to 14 | split testdata goldens (golden rules: test first, exact diff, `nft -c`, `kea-dhcp4 -t`) |
| 6 | **Bed**: `tests/vm/flow.py S1` moved to the elector: both slices placed, a node killed (`kill -9` of the guard: its VIPs expire by themselves), the slice moved and a TCP flow kept, the hold-down failback, forged unsigned frames on the LAN change nothing, each Kea answers from the VIPs it holds, a returning node in its hold-down holds no slice. | Q-HA-49 bed action, R-SPLIT-3 to 7 | bed run, all checks |
| 7 | **Field round**: a checklist in [../admin/](../admin/) for the field unit (cabling, the two node.yml, dmzd.yml, what to pull and what to expect), a version bump and a push. | | the owner's field test |

## Not in this round

The witness as the tiebreak (R-ELECT-10), a per-slice virtual MAC (R-ELECT-25), three or more nodes (R-ELECT-26), `dmzctl ha failback <slice>`
(R-SPLIT-9), IPv6 VIPs, WAN shaping, BIRD and VPN site peers under split (R-SPLIT-10).

## Risks to check early

- **Kea with no IPv4 address on the interface at start** (Q-HA-49 item 4): Kea opens a socket only on an interface that has an IPv4 address. A
  node that starts holding no slice has none. Step 6 checks whether a reconfigure on the transition to MASTER is enough.
- **The WAN default route** exists only while the node holds a WAN VIP (no node IPv4 on the WAN). A node holding no slice has no IPv4 egress:
  accepted by the owner (Q-HA-49, 6). Package updates and NTP then go over IPv6 or wait.
- **An ISP that filters link-local or pins ARP** on the WAN segment: the WAN is never a heartbeat path (R-ELECT-17), and the VIP moves by
  gratuitous ARP only (Q-HA-48 answer 3).
