# keepalive-dmzd: the native HA elector (R-ELECT)

Status of this file: **planned**. Nothing here is built; every requirement is `planned` and production code may not cite one until it is `built` with a test (the spec gate). Direction: [Q-HA-39](../decision/Q-HA-39.md) (owner, 2026-12-03: option B, "we will eventually eliminate keepalived"). That record said no spec change before a proof run; the owner then asked for this spec, so it is written, and the first phase (section 11) is the proof run, done in shadow mode.

Owner's goals (2026-12-03, verbatim): "replace all of ti's functionality, support using ipv6 between nodes for ipv4 and ipv6.  If we're using dmzd without 3rd party involvement, I prefer keepalive-dmzd.  If we must interop we can have keepalived as a fall back." So: this is **keepalive-dmzd**, the native elector, which reproduces every function keepalived gives a VIP pair; it is the **default** for a pair of dmzd nodes; and keepalived **stays**, permanently, as the fallback for a pair that must interoperate with a VRRP peer that is not dmzd. Nothing here removes keepalived from dmzd. Today keepalived does the work (see below).

## 1. Scope and principles

**R-ELECT-1** (planned; Q-HA-39) dmzd shall offer a **native elector** as an alternative to the keepalived VRRP instance of a VIP pair. It decides which node is MASTER, adds and removes the VIPs on the active node, announces them to the segment, and drives the same state files and the same notify chain that keepalived drives today. It lives in the guard (`internal/ha`, `internal/haguardd`): the guard already runs in every pair with a sync key (R-HA-33).

**R-ELECT-2** (planned; Q-HA-39) The control plane shall be **IPv6 only**: election messages ride the signed link-local heartbeat of [../contracts/ha-lease.md](../contracts/ha-lease.md) (UDP 7946 on `fe80::` addresses). No VRRP on the wire, no IPv4 control traffic between the nodes, and an HA interface needs no IPv4 address. The VIPs themselves stay IPv4 (and IPv6) data-plane addresses.

**R-ELECT-3** (planned; Q-HA-39) The elector shall be **opt-in and reversible** until its last phase: `ha.elector: dmzd | keepalived` (schema 2; `dmzd` is keepalive-dmzd). The default is `keepalived` until phase 5 of section 11 and `dmzd` afterwards, for a pair of dmzd nodes; a pair with a peer that is not dmzd always says `keepalived` (dmzd cannot detect a foreign peer, so the admin states it). The value is the same on both nodes (a mismatch is an apply-time error and an AL-HA-15 style sync warning). `keepalived` (the interop fallback) renders what R-HA-4 renders today, byte for byte, so no golden changes. `dmzd` renders no `keepalived.conf` and no drop-in, does not install the package, disables the service, and renders the elector's own settings for the guard. Switching a running pair is a documented procedure (maintenance on, switch the standby, fail over, switch the other), never a hot swap.

**R-ELECT-4** (planned) No behaviour of keepalived that the field or the rig relies on shall be lost silently. Section 2 lists each one; a row without a requirement is an open point, and the section 12 list is the owner's.

## 2. What keepalived does, and where it goes

| keepalived function | Today | Native | Requirement |
|---|---|---|---|
| Election: advertisements, priority, preemption, advert interval, dead interval | VRRP, unicast over the HA link, 1 s | signed heartbeat frames with state, priority and epoch | R-ELECT-5 to R-ELECT-9 |
| Split-brain resolution | the lower priority yields on seeing a higher advert | the lower `(epoch, priority, node id)` yields at once | R-ELECT-9 |
| Adding and removing the VIPs, in order | `virtual_ipaddress` | netlink, same order | R-ELECT-12 to R-ELECT-14 |
| VIPs vanish when the daemon dies | keepalived removes them on stop; a kill leaves them | the kernel removes them: address lifetime refreshed every tick | R-ELECT-13 |
| Gratuitous ARP and unsolicited neighbour advertisement on takeover | `vrrp_garp_*` defaults | raw-socket ARP and NA, repeated | R-ELECT-15 |
| Liveness of the segment the VIP is on (VRRP runs on it) | adverts on the HA link only here; `track_interface` for carrier | carrier through netlink; heartbeat on the LAN segment; gateway probe for the WAN | R-ELECT-16, R-ELECT-17 |
| Weights: maintenance -80, WAN check -60, FAULT on a tracked link | `track_file`, `vrrp_script`, `track_interface` | the same arithmetic, read by the elector | R-ELECT-6, R-ELECT-18 |
| Notify chain: MASTER, BACKUP, FAULT, STOP | `notify.sh` | the elector's transitions, same script and state files | R-ELECT-19 |
| Preempt and `nopreempt` | `ha.preempt` | the same key | R-ELECT-8 |
| Authentication (`auth_pass`, `@@HA_SECRET@@`) | a shared password in the VRRP advert | kept, stronger: every frame is HMAC-signed with the pair's key, with replay protection | R-ELECT-21 |
| Interop with another VRRP router | standard protocol | **kept: `ha.elector: keepalived`, the supported fallback** | R-ELECT-3, R-ELECT-23 |
| `use_vmac` virtual MAC | not used by dmzd | kept: a MAC that moves with the VIPs | R-ELECT-25 |
| More than two nodes (a VRRP group of N routers) | not used by dmzd | kept: a ranked group of N | R-ELECT-26 |
| Shared-WAN pairs (both BACKUP, pivots by `wan.sh`) | keepalived `BACKUP`/`nopreempt` plus the hold file | later phase | R-ELECT-24 |

## 3. Election

**R-ELECT-5** (planned; Q-HA-39) States are the ones the rest of dmzd already reads (`/run/dmz/ha.state`, [../contracts/ha-state.md](../contracts/ha-state.md)): `INIT`, `BACKUP`, `MASTER`, `FAULT`, `STOP`. A node starts in `INIT`, then `BACKUP`. It never starts in `MASTER` (as `preempt: true` primary does under keepalived, R-HA-4): it listens for one **startup grace** (default three dead intervals) and takes `MASTER` only if no live peer is heard, and the higher-ranked one wins when both come up at once.

**R-ELECT-6** (planned) **Priority** is the arithmetic of R-HA-5, unchanged, so every number in the field and the docs keeps its meaning: base 150 (primary) or 100 (secondary); maintenance -80; WAN check failing -60. A tracked interface down is `FAULT`, which carries no VIPs and offers no priority. The node id breaks ties (the role name, as the sync channel does).

**R-ELECT-7** (planned) **Advertisement.** Each heartbeat frame on every path carries the sender's `state`, effective `priority`, `epoch` and `preempt` flag, all inside the signed part ([../contracts/ha-lease.md](../contracts/ha-lease.md) section 3 gets these fields when the phase that builds them starts; frames from a peer without them are heartbeats only). The interval is `ha.elector.advert_interval` (default 1 s, 100 ms to 5 s); the **dead interval** is three adverts, counted per path; a peer is dead only when **every** path has been silent for it (the union rule of R-HA-33's damping, so a broken HA link alone never causes a takeover).

**R-ELECT-8** (planned) **Preemption.** With `ha.preempt: true` the higher effective priority takes MASTER from a healthy lower one, after `ha.elector.preempt_delay` (default 0, up to 300 s) of seeing that it outranks the master. With `preempt: false` a MASTER is never displaced by rank, only by its own FAULT, maintenance or silence. The role flap limiter (R-HA-30) and the damping of R-HA-25 gate **every** transition the elector would make: when the limiter has tripped the elector holds its state, the same as the guard holds keepalived today.

**R-ELECT-9** (planned) **Epoch and split brain.** `epoch` is a counter in `/var/lib/dmz/ha/epoch` (0600), raised by one on every transition into MASTER and persisted before the VIPs are added. A node that is MASTER and hears a MASTER advert with a higher `(epoch, priority, node id)` shall remove its VIPs, announce BACKUP and log the reason within one advert interval; a lower one is ignored (the peer yields on its own). A node that wins on silence alone raises the epoch above the last one it saw, so a returning ex-master always loses to it.

**R-ELECT-10** (planned; Q-LEASE-1 to Q-LEASE-8) **Fencing with the witness.** When a witness is configured ([../contracts/ha-lease.md](../contracts/ha-lease.md) section 8, R-SW-29), a node shall not move from BACKUP to MASTER on silence while the witness reports the peer's lease as live, and shall renew its own lease while MASTER; a MASTER that cannot renew within the lease term shall yield. Without a witness the rule of R-ELECT-5 and R-ELECT-9 stands alone, and `dmzctl doctor` says that no fence is in force. The guard does not use the lease today (R-SW-29 gap); this requirement depends on that wiring.

**R-ELECT-11** (planned) A **clean stop** (the guard's SIGTERM, a reboot through systemd) sends a STOP advert (the death knell of R-HA-42) before it removes the VIPs, so the peer takes over without waiting for the dead interval.

## 4. Owning the VIPs

**R-ELECT-12** (planned) VIPs are added and removed through **netlink**, in the order R-HA-4 gives (`vip.lan`, `vip.wan`, each `vip.secondary` in config order), on the same devices, with the prefix length of the configured CIDR. Removal is in the reverse order. A node in any state but MASTER carries **none** of them: on start, and at every tick, a VIP found on a non-master node is removed and logged (drift repair), and one missing on the MASTER is added.

**R-ELECT-13** (planned; proof needed on the bed before it is built) **Ownership is a kernel lease.** The elector adds each VIP with a finite `valid_lft` and `preferred_lft` of one dead interval and refreshes it every advert, so a guard that is killed, hung or starved loses its VIPs by itself within about one dead interval, instead of holding them beside a peer that has taken over. The guard unit also runs under a systemd watchdog (`WatchdogSec`, `Restart=always`): a hung guard is restarted, and a clean stop removes the VIPs explicitly. If the bed shows that the kernel's address expiry is too coarse (an IPv4 address outlives its lifetime by more than one second), the requirement is revised to a small supervised helper that owns the addresses; it is not dropped, because "the VIPs outlive their owner" is the dual-master failure.

**R-ELECT-14** (planned) IPv6 VIPs (`ha.vip.lan6` and others) use the same mechanism with `nodad` semantics handled (a VIP is not tentative on takeover), and are never deprecated while held. No VIP is added with a label or a broadcast address the rendered networkd files do not already expect; the networkd files remain the owner of the node's own addresses (R-NET), and the elector never touches them.

## 5. Announcing and receiving

**R-ELECT-15** (planned) On a transition to MASTER, after the VIPs are added, the elector shall announce each one: for an IPv4 VIP a **gratuitous ARP** (request form and reply form) from the VIP's device, repeated `ha.elector.garp_repeat` times (default 5, one second apart) and refreshed once after `garp_delay` (default 5 s); for an IPv6 VIP an **unsolicited neighbour advertisement** (override set, all-nodes group) on the same schedule. It also announces again after a link carrier returns. It needs `CAP_NET_RAW` (the guard runs as root already); the packets are built by dmzd from the standard library and `golang.org/x/sys`, and any further dependency needs an entry in [../dev/DEPS.md](../dev/DEPS.md) first. The announcement is the part of a takeover the switches and the upstream router see; its test is on the bed with a real neighbour cache (section 11).

## 6. Liveness, partitions and tracked inputs

**R-ELECT-16** (planned) **Carrier.** The elector watches the carrier of the HA interface, every heartbeat interface, the first LAN zone's device and the WAN device through a netlink subscription (not polling), and enters `FAULT` when a tracked VIP device loses carrier, as `track_interface` does (R-HA-5). A shared-WAN pair tracks the underlay instead of the WAN device (R-SW).

**R-ELECT-17** (planned) **The segment, not only the HA link.** VRRP notices a partition of the segment the VIP lives on because its adverts travel on that segment. The native elector shall give the same property: with `ha.elector.segments` (default `[lan]`) the signed heartbeat is also exchanged, unicast to the peer's learned link-local address, on each named LAN zone's device. A path that is silent on a segment where the peer was heard marks that segment partitioned, and a node that has lost the **segment** the VIPs live on does not take MASTER there. The firewall admits the port on those devices only from `fe80::/10` to `fe80::/10` (as it does on the HA link), rate-limited. **The WAN device is never a segment** (a public interface carries no HA signalling; AL-HA-6 and the `ha_leak` counter already guard that): the WAN is judged by the gateway probe of R-ELECT-18.

**R-ELECT-18** (planned) **Tracked inputs** are read by the elector directly, without the file indirection, and the files stay for compatibility: `/run/dmz/ha.maint` (R-HA-6; any non-zero value applies -80), the WAN gateway check with `ha.wan_check.fall` and rise 2 (R-HA-4 item 3, -60), the guard's verdict (a damped path counts as down), and `dmzctl ha` maintenance. The `ha.hold` file is written for the scripts that read it.

## 7. State files and the notify chain

**R-ELECT-19** (planned) A transition shall do, in this order: persist the epoch (into MASTER), add or remove the VIPs, announce (into MASTER), write `/run/dmz/ha.state` and the role history (R-HA-29), then run the notify script with the same argument keepalived passes (`MASTER`, `BACKUP`, `FAULT`, `STOP`), so the conntrackd handling of R-HA-14 to R-HA-16, the shaping of R-HA-40 and the apply-time state restore of R-HA-12 are unchanged. The script and its goldens do not change for the first native phases. A later phase may move the conntrackd calls into Go; that is its own requirement.

**R-ELECT-20** (planned) `dmzctl ha status` shall show the elector: state, epoch, effective priority and its terms, the peer's view per path (last heard, state, priority, epoch), the fence (witness, or none), the limiter and the last twenty transitions with the reason each one happened (`silence on all paths`, `peer yielded`, `higher epoch seen`, `maintenance`, `link down`, `STOP received`, `preempted`). The status file gains the same fields, so `dmzctl doctor` reads one source. New alert ids (a dual MASTER seen, a transition rate over the limiter, an elector stuck in `INIT`, the epoch file unreadable) are allocated in [../admin/ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md) when they are built.

## 8. Authority and security

**R-ELECT-21** (planned) Authority is the pair's sync key (`ha.sync_key_file`, [../contracts/ha-guard.md](../contracts/ha-guard.md) section 2) and the replay rules of the link-local frame: a frame without a valid MAC, from a source that is not the pinned peer's link-local address, or outside the replay window, never changes the election and never causes a takeover. Authentication is kept and is the HMAC, not a clear-text password: R-HA-8's `@@HA_SECRET@@` substitution is not rendered in `dmzd`, and the key file is the one secret (R-HA-8's rules for its mode, length and equality on every node apply to it). An attacker on a LAN segment who can send unsigned traffic can therefore neither depose the MASTER nor force a split brain; one who holds the sync key could, as with the sync channel today.

**R-ELECT-22** (planned) The elector shall be **deterministic under test**: a pure function of `(state, event, now)` with an injected clock, as R-HA-25 is, with a table-driven suite covering at least: both nodes starting together, one starting alone, a dead peer, a silent HA link with a live LAN path, a partitioned LAN with a live HA link, a returning ex-master with a lower epoch, a clock jump forward and back (the elector uses the monotonic clock), a duplicated, reordered and delayed advert, a missing epoch file, preemption with and without delay, the limiter tripping, and maintenance.

**R-ELECT-25** (planned; owner, 2026-12-03) **Virtual MAC.** `ha.vmac: true` (default false) gives the VIPs a MAC that belongs to the pair and moves with them, so upstream equipment that caches a MAC badly sees no change at a takeover. The VIPs then sit on a macvlan device (mode bridge, fixed MAC, derived from the virtual router id as VRRP's `00:00:5e:00:01:<vrid>` for IPv4 and `00:00:5e:00:02:<vrid>` for IPv6) on the segment device; the macvlan exists only on the MASTER, is created before the VIPs are added and removed after them, and is never a networkd-owned link. The announcement of R-ELECT-15 is sent from it. Open (section 12): how it composes with bridges, bonds, VLANs and the shared-WAN pivot, which the bed must show before a requirement is made of it.

**R-ELECT-26** (planned; owner, 2026-12-03) **More than two nodes.** A group of N nodes (`ha.peers`, a list; `ha.peer` stays the one-peer form), exactly one MASTER, the others BACKUP ranked by effective priority then node id. Each node hears every other on every path; the MASTER is the highest `(epoch, priority, node id)` among live nodes; when the MASTER dies the highest-ranked live backup takes over, and the others stay BACKUP (the rank decides, so two backups never race). A witness fences the whole group. Open (section 12): what the rest of dmzd does with N nodes, which is its own work: the config sync (`peer-sync`) and the key and pin handling are pairwise today, conntrackd synchronizes a pair, DHCP failover (Kea HA) is a pair, and the shared-WAN lease is one holder. keepalive-dmzd N-node election lands first; each of those is a requirement of its own area before an N-node group is supported end to end.

## 9. What is not offered

**R-ELECT-23** (planned) **keepalived stays as the interop fallback.** `ha.elector: keepalived` is a supported mode with no end date: it is what a pair needs when a node of the pair is not dmzd (another vendor's router, a keepalived-based appliance, an OPNsense in a mixed pair). Everything R-HA-4 to R-HA-7 say continues to hold for it, and its goldens do not change. keepalive-dmzd speaks no VRRP on the wire, so it does not interoperate; that is the reason the fallback exists. Not offered by keepalive-dmzd: IPv4 adverts and a peer that is not dmzd. A virtual MAC, a group of more than two nodes and authentication are **kept** (owner, 2026-12-03: "virtual mac, more than two nodes and authentication should all be kept"): R-ELECT-21, R-ELECT-25, R-ELECT-26.

## 10. Shared WAN

**R-ELECT-24** (planned) Shared-WAN pairs (`ha.wan.shared: true`, R-SW) keep keepalived in the first phases: validation refuses `ha.elector: dmzd` with a shared WAN until this requirement is built. The native form replaces the `BACKUP`/`nopreempt` pair, the hold file and `dmz_hold` with the elector's own state, keeps the pivot of `wan.sh` as the thing that moves the WAN address (R-SW-13, R-SW-15), and orders the steps as the contract does: the elector yields, the pivot runs, the peer's elector takes MASTER. The single-ip lease (R-SW-24, R-SW-27) is its fence and is built first.

## 11. Phases and exit criteria

Each phase ends with `make check`, the named proof, and a row in [../dev/NEXT-RELEASE.md](../dev/NEXT-RELEASE.md); the takeover, rollback and HA bring-up rules of CLAUDE.md apply (the local KVM bed first, [../../tests/vm/README.md](../../tests/vm/README.md), then the rigs; rig 1b before rig-1).

0. **Shadow** (`ha.elector: shadow`, added next to `keepalived`): the elector runs inside the guard, sends and receives the extended heartbeat, decides, and **changes nothing**. `dmzctl ha elector compare` prints its would-be decision beside keepalived's actual state, with the time difference of every transition. Exit: on the bed scenarios and rig 1b, a pass of rig-1's suite B and a failover under traffic, no disagreement apart from timing within one dead interval, and every disagreement explained in a bug report or a decision. This is the proof run Q-HA-39 asked for.
1. **The elector as a library and on the bed**: R-ELECT-5 to R-ELECT-11 and R-ELECT-22; R-ELECT-12 to R-ELECT-15 against the bed's neighbours, including a killed guard (R-ELECT-13's proof), a hung guard and a crash with the VIPs held.
2. **Segments and tracked inputs** (R-ELECT-16 to R-ELECT-18) on the bed: partitions of each segment alone and together, carrier flaps, the maintenance file, the WAN check.
3. **`dmzd` on rig 1b** (the takeover proof nodes), then **rig-1 (vip-ha)**: suite B redone with every VIP block, the failover-under-traffic stage, the mesh and performance stages.
4. **Torture, then the soak** (owner's order; no soak before the core stages pass): partition matrix across every path pair, `kill -9` of the guard at each point of a transition, packet loss, duplication and reordering on the heartbeat, an HA link flapping at the limiter's rate, a witness that goes away, clock steps, rapid maintenance toggling, a reboot of each node under load. No second MASTER for longer than one dead interval in any of them; the counted number of seconds with two nodes holding a VIP is the pass criterion.
5. **Default flip** to `dmzd` for new VIP pairs, with the upgrade procedure of R-ELECT-3 and the documentation in [../admin/](../admin/) (the admin UX bar: one switch, one status command, no VRRP vocabulary).
6. **Shared-WAN pairs** (R-ELECT-24). keepalived is **not** removed: it remains the interop fallback (R-ELECT-23), installed only when a document says `ha.elector: keepalived`.

## 12. Open points for the owner

These are not decided; each becomes a decision record (the next free Q-HA id) before the phase that needs it starts.

- **Segments on the LAN** (R-ELECT-17): is sending the signed link-local heartbeat on the LAN device acceptable, given a LAN client can see it (authenticated, not secret)? The alternative is to detect a segment partition by neighbour probes of the gateway and of a known LAN host, which needs a configured target.
- **Kernel address lifetime** (R-ELECT-13): accepted as the design, pending the bed's measurement of how promptly an expired IPv4 address goes away.
- **Preempt delay and advert interval defaults** (R-ELECT-7, R-ELECT-8): the proposal keeps keepalived's 1 s and zero delay so failover times match the rig's measured ones (R-HA-5); sub-second adverts are possible but raise the false-takeover rate on a busy host.
- **Shadow mode as a shipped value** (section 11, phase 0): or only a development switch.
- **Decided (2026-12-03)**: a virtual MAC, more than two nodes and authentication are kept (R-ELECT-21, R-ELECT-25, R-ELECT-26). Still open from keepalived's list: several independent VRRP instances in one node, and arbitrary admin-written track scripts (dmzd has fixed inputs today, R-ELECT-18).
- **N nodes** (R-ELECT-26): conntrackd, Kea HA and the sync channel are pairwise. Is the first N-node target "N electors, still one conntrackd and Kea pair" (the extra nodes are cold or routing-only standbys), or full state sync across N?
- **Dependencies** (R-ELECT-15): hand-built ARP and NA packets over `golang.org/x/sys`, or a vetted library; a library needs its [DEPS](../dev/DEPS.md) entry first.
