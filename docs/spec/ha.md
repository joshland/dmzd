# HA. High availability with static VIPs (R-HA)

Two nodes (a primary and a secondary) apply their own `gateway.yml`, which differ only in `hostname`, their own addresses and `ha.role`. keepalived runs one VRRP instance over a dedicated HA link
(unicast) and moves every shared address (VIP); conntrackd replicates connection state over the same link; Kea runs hot-standby; a notify script records the state and drives conntrackd, the IPv6
pieces and BIRD. The shared-WAN mode (one MAC, one DHCP address, the HA guard, the link-local transport) changes several of these rules and is specified in [shared-wan.md](shared-wan.md) (R-SW-n), not yet
migrated; this file says where.

R-HA-1 to R-HA-17 keep their numbers and their text, R-HA-18 and R-HA-19 are rewritten for what dmzd does now, and
R-HA-20 to R-HA-23 are new in dmzd. Evidence: goldens (`gateway-ha-vpn`, `gateway-ha-6in4`, `gateway-bird-ha`, `gateway-ha-shared-wan*`), Go tests by name, rig blocks (phase B, L, W, X)..

Contracts: [ha-state](../contracts/ha-state.md) (the state and maintenance files that keepalived, the CLI and the other daemons share), [peer-sync](../contracts/peer-sync.md) (configuration sync and key sync between the nodes).

## 10.1 Configuration and what is refused

**R-HA-1** (built; TestHA_RHA1_RHA2_Refused) `ha.enabled: true` turns HA on. Keys: `role` (`primary` |
`secondary`, required), `interface` (the HA link: `match`/`link`, `name` default `ha0`, `address` a CIDR of prefix /30 or larger, required), `peer` (the other node's HA address,
inside that network, not this node's), `vip.lan` (required; same network and prefix as the first LAN's address, not equal to it), `vip.wan` (required with `wan.mode: gateway`
unless `ha.wan.shared`; same network and prefix as `wan.address`, not equal to it or to `wan.gateway`; refused with `wan.mode: bird` and with a shared WAN), `vip.lan6`
([ipv6.md](ipv6.md)), `vip.secondary` (extra shared addresses, each on the first LAN's networks or the WAN's networks), `vrid` (integer 1 to 255, default 10; typed by
the user, the same on both nodes), `auth_pass_file` (required, R-HA-8), `preempt` (boolean, default true). `ha.wan` and the shared-WAN keys: [shared-wan.md](shared-wan.md)
11.1 (R-SW-1).

**R-HA-2** (built; TestHA_RHA1_RHA2_Refused) The following are refused with HA (texts in [validation.md](validation.md)):
- **several LAN zones**: `ha: several LAN zones with HA are not supported yet (ha.vip.lan is one address)`;
- a DHCP WAN without a shared WAN: `wan.address: HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true for one shared DHCP address, SPEC 9.9)`;
- `performance.flowtable: true` (offloaded flows are not kept in sync by conntrackd);
- `ha.vip.wan` with `wan.mode: bird` (each node keeps its own WAN address; [bird.md](bird.md) R-BGP-9).

## 10.2 Plan

**R-HA-3** (built; TestHA_RHA3_StandaloneEmitsNothing; goldens `gateway-ha-*`, `gateway-bird-ha`)
With HA the plan shall have packages `keepalived` and `conntrack-tools`, services `keepalived.service` and `conntrackd.service` (enabled, started; component `ha`), and:

| Path | Mode | Notify | Validate |
|---|---|---|---|
| `/etc/keepalived/keepalived.conf` | 0600 | `restart keepalived` (shared WAN: `reload keepalived`, R-SW-14) | `keepalived -t -f %s` |
| `/usr/lib/dmz/ha/notify.sh` | 0755 | none | none |
| `/usr/lib/dmz/ha/ipv6.sh` | 0755 | none | none; only when R-HA-11 has anything to do |
| `/etc/systemd/system/keepalived.service.d/dmz-ha.conf` | 0644 | `daemon-reload`, `restart keepalived` (shared WAN: `daemon-reload` only) | none |
| `/etc/conntrackd/conntrackd.conf` | 0644 | `restart conntrackd` | none |
| `/etc/systemd/system/conntrackd.service.d/dmz-ha.conf` | 0644 | `daemon-reload`, `restart conntrackd` | none |

plus BIRD's gate files with BIRD ([bird.md](bird.md)) and the shared-WAN files ([shared-wan.md](shared-wan.md) 11.3). Owned (removed when not rendered):
`/etc/keepalived/keepalived.conf`, `/usr/lib/dmz/ha/*`, `/etc/systemd/system/keepalived.service.d/dmz-*.conf`, the two conntrackd paths. Without HA the files are removed
and both services are disabled and stopped. Before installing, the role makes `/run/dmz` and creates `/run/dmz/ha.maint` with `0` if it is missing (`keepalived -t` fails
when a `track_file` is missing, and `/run` is empty after boot).

## 10.3 keepalived

**R-HA-4** (built; goldens `*/etc__keepalived__keepalived.conf`) `keepalived.conf` is the golden byte for byte; its rules, in file order:
1. The comment line, then `global_defs { router_id <hostname>; enable_script_security; script_user root; vrrp_check_unicast_src }`. `vrrp_check_unicast_src` (SR-008): an
   advertisement whose source is not the configured peer is ignored.
2. `track_file dmz_maint { file "/run/dmz/ha.maint"; weight -80; init_file 0 }` (shared WAN: weight 0, and a second `track_file dmz_hold`, 11.3.1).
3. Only with `wan.mode: gateway` and a `wan.gateway` (a static WAN) and no shared WAN: `vrrp_script dmz_wan_check { script "/usr/bin/ping -c 1 -W 1 -I <wan.name> <wan.gateway>";
   interval 2; timeout 3; fall 3; rise 2; weight -60 }` (shared WAN: a different script, 11.3.1). With `wan.mode: bird` there is no WAN check.
4. `vrrp_instance DMZ` with:
   - `state MASTER` when the node is the primary **and** `preempt` is true (and no shared WAN), else `state BACKUP`;
   - `interface <ha link name>`, `virtual_router_id <vrid>`, `priority 150` (primary) or `100` (secondary), `advert_int 1`;
   - `nopreempt` when `preempt` is false (always with a shared WAN);
   - `unicast_src_ip <this node's HA address>`, `unicast_peer { <ha.peer> }` (no multicast);
   - `authentication { auth_type PASS; auth_pass @@HA_SECRET@@ }`: the literal placeholder, substituted at install (R-HA-8);
   - `virtual_ipaddress`, one line `<CIDR> dev <device>` each, in this order: `vip.lan` on the first LAN device; `vip.wan` on the WAN device (if set); each `vip.secondary` in
     config order, on the first LAN device when its network is one of that LAN's networks, else on the WAN device when its network is the WAN address's or a WAN secondary's;
   - `track_interface { <first LAN name> <wan.name> }` (shared WAN: the underlay instead of `wan.name`);
   - `track_script { dmz_wan_check }` when item 3 rendered it;
   - `track_file { dmz_maint }` (shared WAN: also `dmz_hold`);
   - `notify_master "/usr/lib/dmz/ha/notify.sh MASTER"`, likewise `notify_backup` (BACKUP), `notify_fault` (FAULT), `notify_stop` (STOP).

**R-HA-5** (built; rig B: L.state, L.vips, R1, R2, N6.preempt) Priority arithmetic (static VIPs). A tracked interface down puts the node in FAULT.

| Node | Base | Maintenance on (-80) | WAN check failing (-60) | Both |
|---|---|---|---|---|
| primary | 150 | 70 | 90 | 10 |
| secondary | 100 | 20 | 40 | -40 (below keepalived's range; the lowest anyway) |

With `preempt: true` the higher priority takes the VIPs: a primary in maintenance or without its uplink yields to a healthy secondary, and takes them back when it recovers.
With `preempt: false` both nodes start BACKUP with `nopreempt`; no golden or rig run covers this mode (R-HA-6).
Measured on the rig (phase B, run 114 green): a soft failover (`dmzctl ha failover`, R1) and a hard one (`systemctl stop keepalived`, R2) each move the VIPs within the 26 s
window, the primary takes them back (preempt), the longest outage seen by 0.2 s probes through the WAN VIP is under 5 s, a TCP session survives a hard failover (L.session),
and egress pinned to the VIP keeps its source (R2.egress-pinned).

**R-HA-6** (built) `/run/dmz/ha.maint` is a keepalived `track_file`: `0` = normal, any other integer = maintenance (weight -80 applies). It is on tmpfs, so a reboot clears
maintenance. `dmzctl ha maintenance on|off` writes `1` or `0`; `dmzctl ha failover` writes `1` on a MASTER and waits up to `--wait` seconds for the state file to leave
MASTER; maintenance stays on afterwards ([cli.md](cli.md)). Under `nopreempt` a lower priority does not move the master role (that is why the shared WAN uses weight 0,
11.3.1); the static-VIP renderer keeps weight -80 also with `preempt: false`.

**R-HA-7** (built; TestHA_RHA7_Dropin; golden `*/etc__systemd__system__keepalived.service.d__dmz-ha.conf`) The keepalived drop-in (static
VIPs) shall be `[Unit] Wants=conntrackd.service` and `After=conntrackd.service network-online.target`, `[Service] ExecStartPre=/usr/bin/mkdir -p /run/dmz`. Shared WAN: also
`dmz-ha-guard.service` and `ExecStopPost=-/usr/lib/dmz/ha/wan.sh STOP` (11.3.1).

**R-HA-8** (built; TestHA_RHA8_SecretPlaceholder) The VRRP password:
- A rendered file whose content contains `@@HA_SECRET@@` is a secret-bearing file (only `keepalived.conf`). When the plan has one, the apply shall require that
  `ha.auth_pass_file` exists, is owned by root and has no group or other permission bits (mode `..00`), and that its content, trimmed, is 1 to 8 characters (the VRRP PASS
  limit; keepalived refuses a longer one). Failure messages are in [apply.md](apply.md).
- The placeholder is replaced by the trimmed secret only at install time; the rendered plan, the goldens and logs never hold the secret. No backup copy of the installed file
  is kept (SR-021).
- `dmz-setup` generates the secret on the primary (8 characters from a URL-safe random token) and writes it 0600; the secondary is given the same secret by `dmzctl bootstrap --join` (over SSH, with the primary's one-time pairing nonce; the same pull carries the guard's sync key and the tunnel keys, Q-CLI-13; TestBootstrap_QHA9_JoinRefusesSameMachineID and the bootstrap join tests), or by hand.
  The secret file itself is never rendered or rewritten by an apply.
- PASS authentication is a shared password in clear on the HA link; the link must be a direct cable or a dedicated VLAN (SR-008; [security.md](security.md)).

## 10.4 Notify scripts and the state file

**R-HA-9** (built; TestHA_RHA9_QHA6_SiteGate; goldens `gateway-ha-vpn`, `gateway-bird-ha` `usr__lib__dmz__ha__notify.sh`; rig B.L.conntrackd-sync) `/usr/lib/dmz/ha/notify.sh <STATE>` (`/bin/sh`) shall, in order:
1. `mkdir -p /run/dmz`; write `<STATE>` and a newline to `/run/dmz/ha.state.<pid>` and rename it to `/run/dmz/ha.state` (atomic);
2. `logger -t dmz-ha "VRRP state: <STATE>"`;
3. shared WAN only: the WAN pivot `/usr/lib/dmz/ha/wan.sh <STATE>` (11.6);
4. conntrackd, with `CT = /usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf` (the conntrack-tools `primary-backup.sh` pattern):
   - MASTER: `CT -c` (commit the external cache into the kernel), `CT -f` (flush the caches), `CT -R` (resync the internal cache with the kernel), `CT -B` (bulk send to the peer);
   - BACKUP: `CT -t` (shorten kernel conntrack timers), `CT -n` (request a resync from the peer);
   - FAULT: `CT -t`;
   - STOP: nothing;
   each failure is logged with `logger -t dmz-ha "conntrackd -<x> (<what>) failed"` and does not stop the script;
5. when R-HA-11 renders `ipv6.sh`: `[ -x /usr/lib/dmz/ha/ipv6.sh ] && /usr/lib/dmz/ha/ipv6.sh "$STATE"`;
6. when BIRD is in use: `[ -x /usr/lib/dmz/ha/bird-gate.sh ] && /usr/lib/dmz/ha/bird-gate.sh` ([bird.md](bird.md) R-BGP-8);
7. `exit 0`.

**R-HA-10** (built) `/run/dmz/ha.state` holds the last VRRP state (`MASTER` | `BACKUP` | `FAULT` | `STOP`) and is the only state source for `dmzctl ha status`,
`dmzctl status` and `bird-gate.sh`. Missing (no transition since boot): `dmzctl ha status` infers the state from whether the VIPs are on this node and says so; `bird-gate.sh`
treats it as BACKUP.

**R-HA-11** (built; TestHA_RHA11_Ipv6ScriptFollowsVrrpState; golden `gateway-ha-6in4`; rig B: V6.*, H.R.*) `/usr/lib/dmz/ha/ipv6.sh <STATE>` makes the IPv6 pieces follow the VRRP state:
on MASTER add the LAN IPv6 gateway VIPs (`nodad`), bring the 6in4 tunnel up and, with a broker update, start `dmz-he-update.timer` and run `dmzctl ipv6 tunnel update` in the background, restart radvd; on
BACKUP, FAULT and STOP stop radvd first, then remove those addresses, stop the update timer and take the tunnel down (Q-V6-2: the broker is updated by the master only). Rendered only when at least one of these exists. The role runs it once more after
every apply with the state in `/run/dmz/ha.state` (when the file is non-empty), because keepalived runs notify scripts only on a transition. Content and rules:
[ipv6.md](ipv6.md).

## 10.5 conntrackd

**R-HA-12** (built; TestHA_RHA12_Conntrackd; goldens `*/etc__conntrackd__conntrackd.conf`; rig B.L.conntrackd, B.L.conntrackd-sync, B.L.session)
`/etc/conntrackd/conntrackd.conf` is the golden byte for byte (FTFW over UDP, conntrack-tools' `doc/sync/ftfw/conntrackd.conf`). Its variable parts:
- `Sync { Mode FTFW {} UDP { IPv4_address <this node's HA address>; IPv4_Destination_Address <ha.peer>; Port 3780; Interface <ha link name>; SndSocketBuffer 1249280;
  RcvSocketBuffer 1249280; Checksum on } }`;
- `General` fixed values (Nice -1, HashSize 32768, HashLimit 131072, LogFile off, Syslog on, LockFile `/var/lock/conntrack.lock`, UNIX socket `/var/run/conntrackd.ctl` backlog
  20, NetlinkBufferSize 2097152, NetlinkBufferSizeMaxGrowth 8388608);
- `Filter From Userspace`: `Protocol Accept` TCP, UDP, ICMP, plus `IPv6-ICMP` when IPv6 is on; `Address Ignore`: the addresses the box owns, so its own traffic is not
  replicated: `IPv4_address` for 127.0.0.1, this node's HA address, the peer, the first LAN's address, `vip.lan`, the WAN address (when static), `vip.wan`, every LAN and WAN
  secondary address, every `vip.secondary`, without duplicates and **sorted as strings** (byte order, not numeric); then `IPv6_address` for every LAN's IPv6 address and IPv6
  VIP and the 6in4 tunnel's client address, sorted as strings.

**R-HA-13** (built; golden `*/etc__systemd__system__conntrackd.service.d__dmz-ha.conf`) The conntrackd drop-in shall be `[Service]`, `ExecStart=` (reset), then
`ExecStart=/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf`. Reason: the packaged unit ran a bare `conntrackd`, which on Arch did not read the config and listened on an
abstract socket, so `conntrackd -C ... -s`, `dmzctl ha status` and the notify script could not reach it.

## 10.6 Kernel settings

**R-HA-14** (built; TestHA_RHA14_Sysctl; rig B.V6.nonlocal) With HA `/etc/sysctl.d/90-dmz.conf` shall contain
`net.ipv4.ip_nonlocal_bind = 0` and `net.ipv6.ip_nonlocal_bind = 0` (explicit: a host upgraded from a release that set 1 keeps it until reboot otherwise; SR-017: no process
may bind a VIP it does not hold; dnsdist's wildcard bind needs none, R-DNS-3), `-net.netfilter.nf_conntrack_tcp_be_liberal = 1` and `-net.netfilter.nf_conntrack_tcp_loose = 1`
(the leading `-` lets `sysctl --system` ignore a missing key). Without HA the file has `-net.netfilter.nf_conntrack_tcp_loose = 0` (a stray ACK must not create state) and no
`be_liberal` line.
Why `tcp_loose = 1` is explicit: connections synced by conntrackd arrive mid-stream on the new master and must be picked up; a node that previously ran a single-node config
keeps `tcp_loose = 0` until reboot unless the value is written, and then every flow that conntrackd flushes at its start turns INVALID and is dropped (rig run 99: the runner
lost CI). `tcp_be_liberal = 1` also lets out-of-window segments through as valid, the documented price of mid-stream pickup (SR-017).

## 10.7 Firewall, DHCP, DNS, BIRD

**R-HA-15** (built; TestHA_RHA15_PeerRules; rig B.L.vrrp-allowed) The input chain shall accept from the peer (`iifname <ha link>
ip saddr <ha.peer>`) exactly: `ip protocol vrrp`, `udp dport 3780` (conntrackd), `tcp dport { 22, 8000 }` (ssh, the Kea HA API), ICMP echo-request, echo-reply,
destination-unreachable and time-exceeded; with a shared WAN also `tcp dport <sync_port>`. Nothing else from the peer (SR-008). SNAT to the WAN VIP and the rest of the
ruleset under HA: [firewall.md](firewall.md).

**R-HA-16** (built; link) Kea hot-standby over the HA link, port 8000 on each node's HA address, server names `dmz-primary` / `dmz-secondary`: [dhcp.md](dhcp.md)
(rig B.L.kea-ha, L.kea-standby (the standby serves after the primary's Kea stops, 22 s in run 47), L.kea-back). DNS: both nodes run dnsdist and Knot, R-DNS-22. BIRD: only
the master runs the `dmz_*` sessions, R-BGP-8.

## 10.8 Shared WAN, config sync, open items

**R-HA-17** (built; [shared-wan.md](shared-wan.md)) With `ha.wan.shared: true` the rules above change as 11 says: R-SW-1 (validation), 11.3.1 (keepalived: both BACKUP,
`nopreempt`, maintenance weight 0, `dmz_hold`, `wan-check.sh`, underlay in `track_interface`, `reload` instead of `restart`, R-SW-14), 11.3.3 and R-SW-2 (VRRP must not leave
on the WAN), 11.3.4 (sysctl), 11.6 (the WAN pivot in the notify script). R-SW-12: single-node and static-VIP HA configs render as before.

**R-HA-18** (built; TestPushSharedSections, TestPushRefusedWithoutThePinnedCertificate, TestSyncRefusesAnUnsharedSection, TestDiagnose_QHA11_ZoneMismatch, TestSyncHold_QHA12_SwitchRoundTrip, TestExplainSync_QHA12_Causes, TestSyncSwitch_QHA12_RefusesBothWays,
TestSyncResult_QHA12_RecordedWithItsCause, TestSyncCommands_QHA12, TestDiagnose_QHA12_Drift, TestHADriftConds_QHA12, TestSyncFailConds_QHA12; rig N1 (skipped until the rig has the admin overlay); Q-HA-11, Q-HA-12) The nodes still apply their own `gateway.yml`; what must be equal on both
is kept equal by a **sync over the admin overlay** ([peer-sync](../contracts/peer-sync.md)): the sections `firewall`, `vpn`, `dns`, `monitor` and `performance` are the shared ones, a node pushes them to its peer (plan on the peer, apply under the rollback timer,
check the peer's API answers, confirm), and the node-own keys (`hostname`, addresses, `ha.role`, `vrid`, the secret, `preempt`, the VIPs) are never synced. A difference between the nodes is **alarmed, not refused** (Q-HA-12): `dmzctl doctor` compares every shared section with the
peer's (AL-HA-15) and the shared zone keys (AL-HA-14), and the alert engine raises AL-HA-15 after a 3 minute hold. A node that **cannot transmit what it expects the peer to accept** records the failure with its cause and a clear message (what it expected, what happened, what to
do: peer unreachable, certificate not the pinned one, token refused, the peer has sync switched off, the peer rolled back, the peer refused) in `/var/lib/dmz/ha-sync.json`; `dmzctl ha status` and the doctor show it and the engine raises AL-HA-16. For a stepped migration or an A/B test the operator can
**switch sync off** on a node (`dmzctl ha sync off --reason ...`, state in `/var/lib/dmz/ha-sync-hold.json`, `on` to resume): while it is off nothing is pushed to the node (the peer's plan and apply are refused with HTTP 409 and a message naming the switch), the node pushes nothing and pulls no keys, and a
difference is shown as intended, with who, when and why, never raised.

**R-HA-19** (not built) HA with several LAN zones is refused (`ha: several LAN zones with HA are not supported yet (ha.vip.lan is one address)`, R-HA-2).

## 10.9 What dmzd adds

**R-HA-20** (built; TestHA_RHA9_QHA6_SiteGate, TestHAGate_RHA9_QHA6; rig X; Q-HA-6) In a schema v2 document with HA, a site-to-site peer that has an `endpoint` shall be held by the VRRP MASTER only: the BACKUP, FAULT and STOP node keeps it out of the
tunnel, so the partner never follows the backup's address (`ha_gated` peers are configured only while the node is MASTER). Only schema 2 does this; every v1 document and every reference render is unchanged.

**R-HA-21** (built, gap; TestTunnelKeys_RHA21_ServedByAnHANodeOnly, TestTunnelKeys_RHA21_BackupAdoptsAndNeverOverwrites, TestTunnelKeys_RHA21_PrivateKeysNeedPeerScope, TestTunnelKeys_RHA21_PrimaryNotifiesAfterAChange,
TestTunnelKeys_RHA21_SyncEndpointReportsAConflict, TestPublicKeyDigests, TestTunnelKeys_QHA13_ServedSealedToThePairedNode, TestTunnelKeys_QHA13_PairedBackupTakesOnlySealedKeysFromThePinnedPrimary, TestTunnelKeys_QHA13_UnpairedBackupExplains; rig X (still a lab copy of the keys: the rig phase for the sync is open); Q-HA-3, Q-HA-8, Q-HA-13) The site-to-site and road-warrior tunnel keys shall be kept equal between the HA nodes
automatically ([peer-sync](../contracts/peer-sync.md)): the **backup** (`ha.role: secondary`) pulls the **primary**'s key pairs over the admin overlay's pinned, authenticated API (`GET /v1/keys/tunnels`, peer scope: it serves private keys, R-SEC-40) and writes
the ones it has none for (private 0600, public 0644, root), then reloads that namespace's tunnels. It shall **never overwrite** a different private key of its own: that tunnel is a conflict, reported (HTTP 409 naming it, and AL-HA-11 from
the public-key digest comparison), and the operator decides. The pull happens when the backup's API starts, when the primary asks (`POST /v1/keys/sync`, which the primary calls after a confirmed change), and on request; there is no timer. The
overlay's own node keys are not synced: they are rotated by hand. Every key from the peer is checked for the WireGuard form and the tunnel name, never the peer's path, picks the directory. **Gap:** the rig phase that rotates a key on the primary and checks
the backup's handshake after a failover (Q-HA-8's last test action) is not written; until then the sync is verified by unit tests only.
Between **paired** nodes (a pair key and a pin exist: `dmzctl ha pair`, or `ha.peer_key`) the key pairs are **sealed** (R-HA-24): the primary answers `GET /v1/keys/tunnels` with a blob sealed to its pinned peer's node key and no key in the clear, so a stolen token reads nothing; the backup opens it with its own pair key, accepts it only
from the pinned primary and only if it is no more than 10 minutes old, and **refuses a plaintext answer** (a downgrade). A pair without node keys keeps the plaintext path inside the pinned, token-authenticated channel.

**R-HA-22** (built; TestHA_RHA22_QHA24_BirdWanAcceptedInV2; Q-HA-1, Q-HA-2, Q-SCOPE-1, Q-HA-24) With HA, `preempt: false` keeps the maintenance weight at -80 (Q-HA-1; R-HA-6). HA with `wan.mode: bird` is accepted in a **schema 2** document (Q-HA-24, owner 2026-11-13: "bird remains untested ad unvetted, it must be moved to schema-2, and we will eventually implement it"; the earlier schema 2 refusal of Q-HA-2 is lifted). It is rendered and unit-tested only: it has never run on the rig and bird stays unvetted ([not-built](not-built.md)). The reference example (golden `gateway-bird-ha`) is a schema 2 document.

**R-HA-23** (built, gap; rig L, W; Q-HA-4, Q-HA-5, Q-HA-9, Q-HA-10) The shared-WAN pivots, the guard and its control socket, the link-local transport (`ha.link.mode: linklocal`) and the pairing of the nodes (`dmzctl ha pair`, `dmzctl bootstrap`) are specified in
[shared-wan.md](shared-wan.md) (R-SW-1 to R-SW-22, R-SW-34, R-SW-35) and [shared-wan-lease.md](shared-wan-lease.md) (R-SW-23 to R-SW-33, R-SW-36 to R-SW-40), with their contracts [ha-guard](../contracts/ha-guard.md) and [ha-lease](../contracts/ha-lease.md).
**Gap:** the standby's default route via `ha.vip.lan` (metric 2000, Q-HA-4) is built for schema 2 and seen on the rig (N10), without the internet-through-the-active-node scenario (R-SW-35); the single-ip lease and the witness are not built (R-SW-23 to R-SW-33).

**R-HA-24** (built, gap; TestSeal_QHA13_RoundTrip, TestSeal_QHA13_OnlyTheNamedSenderCanHaveMadeIt, TestSeal_QHA13_TamperingAndContext; Q-HA-13) Secrets the two nodes share shall be sealed to the node they are for with the nodes' own approved pair keys (`internal/ha/seal`, standard
library only): a fresh X25519 key per blob, an AEAD key from HKDF-SHA256 over the ephemeral-to-recipient and the sender-static-to-recipient Diffie-Hellman results and all three public keys, AES-256-GCM, the header and a context string as additional data. A blob opens only with the recipient's private key and only if its
sender is the one the pin names; every changed byte, another context and a blob made with another key refuse to open, with an answer that says no more than that. Stated limits: no forward secrecy against the recipient's own key, and a stolen recipient key can forge blobs to it; the replay window is the caller's (the
tunnel-key sync puts an issue time in the payload). **Not yet built:** the VRRP password and the guard's sync key riding the *sealed* tunnel-key exchange for later **rotation** (today both travel only at `bootstrap --join`, over SSH with the nonce; a rotation is by hand on both nodes, which is the gap `dmzctl ha keys rotate` would close), and the rig phase for the sealed exchange (Q-HA-13 Actions).


**R-HA-25** (built, gap; TestFlapDamping_RHA25_SuppressionPoint, TestFlapDamping_RHA25_SteadyState, TestFlapDamping_RHA25_DownIsNeverDelayed, TestFlapDamping_RHA25_OnePenaltyPerTransition, TestFlapDamping_RHA25_HoldUp, TestFlapDamping_RHA25_MaxSuppressBounded, TestFlapDamping_RHA25_ReuseAndReport, TestParams_RHA25_Validate, TestAllPathsFailSafe_RHA25, TestStep_RHA25_PureAndClockSafe, TestFlapDamping_RHA25_StatusReportsRawAndDamped, TestFlapDamping_RHA25_AlarmRaisedAndCleared, TestFlapDamping_RHA25_MachineReadsDampedState, TestFlapDamping_RHA25_DownIsNeverDelayed, TestFlapDamping_RHA25_HoldUpBeforeTrust, TestFlapDamping_RHA25_LLPathsAreDampedPerPath, TestFailSafe_RHA25_NoPromoteWhenEveryPathIsSuppressed, TestFailSafe_RHA25_MachineKeepsPhase, TestDampConfig_RHA25_ValidateAndDefaults, TestStatusShared_RHA25_ShowsRawDampedAndAlarms; Q-HA-16) Flapping. An interface, a heartbeat path, the HA overlay or a WAN link that goes down and up repeatedly shall not make the pair change role, move the VIP or run the WAN pivot on every transition. The mechanism is damping with a hold-up entry (Q-HA-16, decided 2026-11-12):
1. **Suppression only delays up, never down.** A suppressed interface is "not yet trusted as up"; a real failure is always acted on at once. This holds for every consumer and in particular for the heartbeat paths.
2. **One penalty per physical down transition**, not per event, notification or re-evaluation, so the guard, VRRP and the pivot reacting to one flap count it once.
3. **Hold-up entry:** a path must be stable for N seconds before it counts as up at all; damping layers on top, so sub-second glitches earn no penalty.
4. **Damping:** the penalty rises by a fixed amount per down transition and decays with a half-life; above the suppress threshold the interface is held not-up for decisions until the penalty falls below the reuse threshold. The penalty is clamped at a maximum (max-suppress, default four half-lives) so release is bounded.
5. **Per-class defaults** (heartbeat path, HA link, overlay, WAN link) as config keys, each documented with the flap rate it is chosen to catch: steady-state penalty is 1000·f/(1−f) with f = 2^(−period/half-life); a 30 s half-life catches a drop every 10 s, a 5 to 10 s half-life only fast flaps. Heartbeat and HA links get shorter suppression, the WAN link may tolerate longer.
6. **Raw and damped state are separate.** The raw link state is always reported truthfully; only the decision layer (guard, VIP, WAN pivot) reads the damped state. `dmzctl ha status` shows both, with the penalty, the flap count and the time to reuse, and an alarm.
7. **All paths suppressed: fail safe.** The node does not promote on stale or suppressed data, keeps its current role and raises an alarm. An optional cap on how many paths may be suppressed at once is not required.
8. **The WAN pivot has a minimum interval between runs**, a cheap rate limit and not a second damping system.
9. **The library is a pure function of (state, event, now)** with an injected clock. The penalty does not survive a dmzd restart (documented); R-HA-30's counter does.
Built in the guard (shared-WAN mode, the only mode that has a guard process today): the guard (`internal/ha/damping.go`) keeps one damper per path it observes (`ha_link`, `peer_lan`, one `ll:<iface>` per link-local heartbeat path), steps them every tick, and hands the state machine the damped observations only (rules 1 to 4, 6). With no path trusted and one suppressed or in hold-up the machine does nothing for the tick: it keeps its phase and role and the guard raises AL-HA-25 for `all paths` (rule 7). The status file's `damping` object and `dmzctl ha status` show raw and damped state, penalty, drops, time to reuse and the alarms; `dmzctl doctor` raises AL-HA-25 as check `ha.flap`. The class defaults are the library's.
Gap: (a) VIP-HA mode has no guard process yet (Q-HA-18 = A: the guard becomes the single authority there), so keepalived's own VRRP decisions, Kea's partner-down and conntrackd do not read the damped state; (b) the config keys for per-class overrides do not exist: `ha.Config.Damping` takes them and rejects a set that cannot work, but `gateway.yml`, the schema, validation and the renderer do not carry them (reference/gateway.schema.json is the owner's; the keys wait for the Q-HA-22 renderer work to land); (c) the overlay and WAN classes have no input (nothing observes the overlay or a WAN link in the guard; the WAN pivot is in keepalived's notify script); (d) rule 8, the pivot's minimum interval, is not built (the pivot runs in the notify shell, `wan.sh`, outside the guard); (e) the rig phase (`ip link set down/up` at 2 s per class, a real down during suppression) is not written.

**R-HA-30** (built, gap; TestRoleRate_RHA30_TripsAndCoolsDown, TestRoleRate_RHA30_PersistentFlapTrips, TestRoleRate_RHA30_Persists, TestLimiterParams_RHA30_Validate, TestRoleRate_RHA30_GuardTripsAlarmsAndPersists, TestRoleRate_RHA30_CooldownClearsAndOperatorResets, TestRoleRate_RHA30_TrippedBlocksAutomaticTakebackOnly, TestRateReset_RHA30_AsksTheGuard; Q-HA-16) Role-change rate limit. After N role changes in M minutes the node shall stop initiating failover, raise an alarm and wait for a cool-down or the operator. It is the backstop for churn that interface damping cannot see (a crashing process, a bad health check) and for the rig assertion of at most one role change under a flapping link. N, M and the cool-down are config keys with documented defaults; the counter survives a dmzd restart. Built in the guard (shared-WAN mode): a role change is the node's keepalived state entering or leaving MASTER while the guard runs; each is recorded in the limiter, whose counter is saved atomically in `/var/lib/dmz/ha-rolerate.json` and survives a restart. At the Nth change in the window the limit trips: the guard logs and lists AL-HA-30 (`dmzctl doctor` check `ha.rolerate`), and while tripped no *automatic takeback* starts. The cool-down ends it, or `dmzctl ha rate-reset` (guard request `ratelimit`). Stated limit: what the guard initiates in shared-WAN mode is the automatic takeback; the release of a node whose peer is dead (R-SW-8: nobody stays dark) and the operator's `dmzctl ha takeback` are not blocked, and the VRRP election itself is keepalived's (a VIP-HA node's failover is not gated until the guard is the authority there, Q-HA-18).
Gap: the limiter's N, window and cool-down are not config keys (`ha.Config.Damping.Limiter` takes them; `gateway.yml` and the schema do not carry them, see R-HA-25 gap b), VIP-HA mode has no guard to count in (R-HA-25 gap a), and the rig assertion (a persistent flap trips the limiter) is not written.

**R-HA-26** (planned; Q-HA-15, Q-HA-13) Rotation of the pair's shared secrets. `dmzctl ha rotate` shall rotate the VRRP password and the guard's sync key over the sealed exchange (R-HA-24), and **shall refuse unless the backup node is in maintenance** (it puts the backup there itself and lifts it afterwards): a backup in maintenance does not contest the VIP, so the moment the two nodes hold different VRRP passwords cannot make two masters. The sync key may in addition be accepted under the old and the new key id for a window. Not built.

**R-HA-27** (built, gap; TestReadiness_RHA27, TestParseConntrackd_RHA27, TestStatus_RCLI26; Q-HA-21) Failover readiness. `dmzctl ha status` shall end its facts with a verdict, the same in VIP-HA and shared-WAN: `failover     ready`, or `failover     NOT ready` followed by one `  - <reason>` line for every check that fails. The checks, seen from this node: keepalived is active; the peer answers on the HA link; maintenance is off; sync is not switched off and the last sync of each kind succeeded (the nodes may otherwise differ); conntrackd answers and reports no failed cache operations; Kea (when any LAN serves DHCP) is active; and with a shared WAN the guard says it is ready. A line `replication  internal N, external M, failed F` gives the counts the conntrackd check rests on: on the standby the external count is the peer's flows it holds. Gap: replication lag as a difference (entries, seconds) needs the peer's count and is R-HA-28; the Kea HA state (partner up, not only the unit) and the peer's own verdict are not yet read.

**R-HA-28** (planned; Q-HA-21, Q-LOG-1) Replication lag. Status and the metrics shall show the lag of the replicated state: entries (the active node's internal cache against the standby's external cache) and seconds since the last update, per replicated kind. Lag above a limit makes R-HA-27 say `NOT ready` and raises an alert. It needs the peer's count, so it comes with the peer exchange the event log also needs; the limit is set when it is built.

**R-HA-29** (built, gap; TestHA_RHA29_RoleHistory, TestHistory_RHA29; goldens `*/usr__lib__dmz__ha__notify.sh`; Q-HA-21, Q-LOG-1) Role history. `notify.sh` shall append one JSON line to `/run/dmz/ha.history` for every state it is called with: `{"ts":<unix seconds>,"src":"ha","ev":"role","from":<previous state or "none">,"to":<new state>,"cause":<cause>}`, reading the previous state before it overwrites `ha.state`, and keep the last 100 lines. The cause is inferred, because keepalived passes only the state: `maintenance` when `/run/dmz/ha.maint` holds 1, else `fault` for FAULT, `stop` for STOP, else `vrrp` (the peer or the priorities decided). `dmzctl ha history [--json]` prints it. The line is the event shape of the event log (Q-LOG-1). Gap: the file is in `/run`, so it does not survive a reboot, and it holds only this node's changes; the durable, peer-inclusive history is the event log, which is not built (docs/design/event-log.md). A tracked interface going down is not yet told apart from a priority decision.

**R-HA-31** (built, gap; TestCheckWindow_RHA31, TestVersionsDiffer_RHA31, TestPush_RHA31_WindowN_NMinus1, TestReceiver_RHA31_RefusesASenderOutsideTheWindow, TestHADriftConds_RHA31_HeldBackWhileVersionsDiffer, TestPairSkewConds_RHA31, TestDiagnose_RHA31_DriftHeldBackWhileVersionsDiffer, TestPairProtocolFromEnv_RHA31; rig N11.win.*, N11.skew.* written, not yet run; Q-HA-19) Version skew in a pair. Each node has a **pair protocol version** (`pairing.ProtocolVersion`, 1 in 1.34.5; a node that predates it reads as 0) and sends it with its dmzd build: in the `X-DMZ-Pair` header of every call to its peer, and as `pair_protocol` and `dmzd_version` in `GET /v1/sync/shared` and `GET /v1/ha/pair-facts`. A peer within **one** version of this node's (N and N-1, seen from the newer node) is accepted. Outside that window sync is refused on both sides: the pushing node plans, applies and confirms nothing and records the failure with the cause `version-skew`, the receiving node answers `POST /v1/sync/plan` and `/apply` with 409 `pair_skew`, the engine raises AL-HA-16 (subject `version`) and the doctor reports `ha.version` as a defect. While the two nodes run different dmzd builds (or protocol versions) the drift alarm AL-HA-15 is **held back** (the plan hash includes the dmzd version, Q-APPLY-5, so every rolling upgrade would otherwise raise it); the doctor says "held back". The **upgrade order** is the backup first, in maintenance (R-HA-26, Q-HA-15), then a failover, then the old primary ([HA-SETUP.md](../HA-SETUP.md), Upgrading a pair). Gap: the version is not in the link-local hello frame, because that frame is signed over its own bytes and a node of the previous version would reject a hello with an added field, which is the break the window exists to avoid (it is in the HTTP exchange only); the tunnel-key pull and a coordinated apply (F-10) do not check the window yet; the rig block N11 (phase N, `n11-*`; written, not yet run) runs the pair at N and N-1 and two versions apart by starting hostb's `dmzd serve` with the test hook `DMZ_PAIR_PROTOCOL=N` (cmd/dmzd, TestPairProtocolFromEnv_RHA31; not an operator setting).


**R-HA-32** (built; TestHA_RHA32_QHA23_Schema1Refused, TestHA_RHA32_QHA23_ExamplesRenderSchema2, goldens `gateway-ha-*`, golden_errors `ha-schema1`; Q-HA-23, Q-HA-22) HA is a schema 2 feature. A schema 1 document with `ha.enabled: true` shall be refused with `ha.enabled: a schema 1 document cannot enable HA: move it to schema_version: 2 (Q-HA-23)`. The check runs after every other check and speaks only when the document has no other error, so a schema 1 HA document that is also wrong keeps the error list it had (`reference/golden_errors`); the golden_errors case `ha-schema1` (owner, 2026-11-13: "5. Let's do it") holds the message. There is no exception: a bird WAN is accepted in schema 2 (R-HA-22), so it moves too. The six HA reference examples are schema 2 documents (`schema_version: 2`, nothing else changed) and their goldens carry what schema 2 adds for a pair (R-HA-20, R-SW-35, R-DNS-24, R-OVL-2); `dmzctl setup` writes `schema_version: 2` when it enables HA (with a bird WAN too). Gap: `reference/gateway.schema.json`, which has no `schema_version` key (the schema test drops the key before it checks the examples). Its `ha.sync_key_file` and `ha.sync_port` wording now says every schema 2 pair (owner, 2026-11-13: "6. ok").

**R-HA-33** (built, gap; TestBuildConfig_QHA18_VipPairHasAGuard, TestGuard_QHA18_VipPairRunsTheMachine, TestRun_RCLI36_StartupErrors, TestSyncKey_QHA18_VipPairV2, TestKeaGateWanted_RHA33, TestKeaGate_RHA33_HoldsWhileTheNativePathLivesAndReleasesWhenItDies, TestKeaGate_RHA33_NilGateIsInert, TestKeaSocketGate_RHA33, TestKeaSocketGate_RHA33_RefusalAndListForm; Q-HA-18, Q-HA-22) The guard in every HA pair. The guard (`dmz-ha-guard`) shall be the single HA authority in VIP-HA as in shared-WAN HA: a pair has `ha.sync_key_file` (and `ha.sync_port`, default 7307), a schema 2 VIP pair included, and the guard runs from it (`haguardd.BuildConfig` reads the model without `ha.wan.shared`; a VIP pair has no takeback, no witness and no shared-WAN settings, so its machine runs in mode `manual`; a peer LAN address is pinged only when the document names one). `dmzctl ha pair` and the pairing hello are signed with that key in every pair, and `dmzctl bootstrap` generates it for a VIP pair as for a shared-WAN pair (R-HA-24, Q-HA-13). A schema 1 document keeps refusing `ha.sync_key_file` without the shared WAN (its goldens are the owner's). **Gap:** no unit for the guard is rendered for a VIP pair (rendering it changes the goldens of the six HA examples, which move to schema 2 first, Q-HA-22), so no VIP pair runs a guard yet; keepalived does not follow the guard's verdict in VIP mode (the notify script and the flag files are still the VIP interface); the role-change limiter and the path dampers (R-HA-25, R-HA-30) are libraries nothing calls in either mode; the Kea takeover gate (Q-HA-14 option (a)) is built as a library: `ha.KeaGateWanted` (hold the standby's Kea while a native path hears the peer, release at once when none does), the guard's per-tick `gateKea` with a retry, and `haguardd.KeaSocketGate` over the control socket, unit-tested against a fake Kea socket; but no daemon sets `Guard.KeaGate`, because which Kea command holds a hot-standby server out of partner-down is unproven (`ha-maintenance-start` is sent to the server that takes over, so on the standby it may have the wrong direction): the rig phase L8 (cut only UDP 51910, assert that exactly one DHCP server answers) decides the command, in `DefaultKeaGateCommands`; a schema 1 document with `ha.enabled` is refused (R-HA-32).

**R-HA-34** (built, gap; TestSample_RHA34_RaiseAndClearWithHysteresis, TestSample_RHA34_ThresholdIsWellBelowTheReplayWindow, TestSample_RHA34_StaleSourceKeepsTheAlarmUntilFreshSamplesClearIt, TestSample_RHA34_PureAndClockSafe, TestExchange_RHA34_OffsetCorrectedForDelayAndTruncation, TestFromSeconds_RHA34_UnbiasedOverASecond, TestTracker_RHA34_EdgesOncePerSource, TestPeerCallTimed_RHA34_TimingOnlyFromAVerifiedAnswer, TestClockDrift_RHA34_SkewedPeerRaisesAndClears, TestClockDrift_RHA34_InStepPairRaisesNothing, TestClockDrift_RHA34_BeyondTheReplayWindowTheChannelFailsAsBefore, TestClockDrift_RHA34_LinkLocalSourcesAreReportedPerPath, TestClockDrift_RHA34_DoesNotTouchTheMachine, TestPath_RHA34_FramesMeasureThePeersClock, TestPath_RHA34_PeerBeyondTheReplayWindowIsStillMeasured, TestPath_RHA34_ReplayedFramesAreNoReading, TestPath_RHA34_NoReadingBeforeAFrame, TestPairFacts_RHA34_TimeIsOptionalBothWays, TestStatus_RHA34_ShowsThePeerClockOffsetAndTheAlarm, TestDiagnose_RHA34_PeerClock, TestDiagnose_RHA34_GuardAlarm; rig N11.clock.* (written, not run); Q-TIME-1 amendment 1) Clock drift between the nodes of a pair is an error. The two nodes' clocks shall be compared from the authenticated timestamps they already exchange, the offset (the peer's clock minus this node's, seconds) kept smoothed per source, and an **ERROR** raised when it reaches a named threshold well below the 10 s at which frames are refused, so the drift is reported before the pair stops talking. Alert id **AL-HA-31** ([../ALERT-CATALOGUE.md](../ALERT-CATALOGUE.md)); contracts [ha-guard](../contracts/ha-guard.md) (3.3, 3.1), [ha-lease](../contracts/ha-lease.md) (3, 4, 6), [peer-sync](../contracts/peer-sync.md).
1. **The constants** (`internal/ha/drift`, named, one place): raise at a smoothed offset of **2 s** (`RaiseAt`), clear below **1 s** (`ClearBelow`; the hysteresis keeps a drift that hovers at the threshold from flapping the alarm), smoothing weight 0.3 per sample (`Alpha`), at least 3 samples since a source started before it can raise (`MinSamples`: one odd frame never raises), a source with no sample for 60 s has no reading (`StaleAfter`). 2 s is under half of the 10 s `ha.ReplayWindow`; the timestamps carry whole seconds, which with the bias correction (`TruncBias`, half a second added) leaves a reading within half a second of the truth: a real drift of 2.5 s or more always raises, one of 1.5 s or less never does, and between them it depends on the phase of the second.
2. **Sources.** Every source has its own smoothed offset and its own alarm; the pair's alarm is raised while any source is. (a) **`channel`**: the signed request and answer of the peer API (`GET /state`, every guard tick, over the HA link in every pair: ha-guard 3.1). The answer is stamped by the peer and bound to the request's nonce and signature, so it is a true and fresh reading and no replay; the offset is the peer's stamp (plus the truncation bias) minus the midpoint of the exchange on this node's clock, which **corrects the one-way delay** (`drift.Exchange`), and the round trip is reported. A reading is taken also from an answer refused as `answer too old`. (b) **`ll:<iface>`** (link-local mode): every frame of a heartbeat path that passed the MAC, the pair and interface match, the own-node and pin checks, and the replay rules (`seq` newer than the last reading of that boot, or a new boot whose `ts` is not older). The frame is one-way with no answer to pair it with, so no delay is subtracted: on a dedicated link-local path the delay is far below the one-second resolution. A frame refused only as `stale timestamp` still counts (its MAC is valid and its sequence is new), so a peer beyond the window is the one measured; the replay and boot rules, the verdict and everything else about such a frame are unchanged. A frame replayed with an old sequence is no reading. (c) **`GET /v1/ha/pair-facts`** (the admin overlay, the pinned certificate and a token): the answer carries the node's clock as `time` (epoch seconds with a fraction); `dmzctl doctor` reads it with the midpoint of the request, one reading, no smoothing: this is the only source in a VIP pair until the guard runs there (R-HA-33 gap) and a second, independent reading in a shared-WAN pair, as chrony's own offset (`chronyc tracking`) will be (R-TIME-n, time.md).
3. **The guard** (`internal/ha/clockdrift.go`) steps the sources each tick, logs `alarm AL-HA-31 raised: the peer's clock is +5.0 s from this node's (<source>) ...` and `alarm AL-HA-31 cleared: ...` once per edge, and writes the `clock` object of `/run/dmz/ha.guard` (ha-guard 3.3). **Nothing in the state machine reads it**: a skewed pair holds the same phase and role as an in-step one (an alarm, not a decision). A raised error stays raised while its source is silent (a peer so far off that its calls are refused falls silent too, and clearing would report the worst case as fixed) and clears when fresh samples are back under 1 s; a restart of the guard forgets it.
4. **`dmzctl ha status`** prints `clock        peer 5.0 s ahead of this node (an error from 2 s, cleared below 1 s)`, one `  clock src` line per source (smoothed offset, readings, round trip, `DRIFT`) and `  ALARM      AL-HA-31: ...`; nothing when there is no reading. **`dmzctl doctor`** raises `ha.clock` (the guard's alarm, with its source) and `ha.clock.peer` (its own reading) as **defects** with alert `AL-HA-31` (exit 2), says OK with the measured offset otherwise, and warns when the peer cannot be read.
5. **Compatibility** (R-HA-30's frame rules, R-HA-31's pair protocol window). **No wire change to an existing frame.** An added field in a link-local frame would be inside the signed JSON that an N-1 node re-marshals without the field, so every heartbeat of the new node would fail its MAC on the old one: the same break R-HA-31 names for the version in the hello. The offset therefore comes from the `ts` field every version already sends, so `v` stays 1 and a pair of N and N-1 measures the same way from both sides; `pairing.ProtocolVersion` stays 1 (nothing a node says to its peer changes meaning). The one added field is `time` in the `GET /v1/ha/pair-facts` answer (an optional JSON number, omitted when 0): an N-1 reader ignores it, and a reader whose peer lacks it reports `the peer does not report its time` (a warning, not a defect).
6. **Replay and boot rules are unaffected**: the drift reading has its own replay memory (boot, sequence, timestamp) and never touches the heartbeat's `peerSeq`, `peerTS` or `lastSeen`; a replayed or older-boot frame is dropped exactly as before (`TestHandle_QHA9_Replay`, `TestPath_RHA34_ReplayedFramesAreNoReading`); the fuzz targets of `internal/ha` and `internal/ha/ll` run unchanged.
Gap: (a) beyond ±10 s the signed channel itself is refused by the peer (ha-guard 3.1: `stale or replayed`) and the answer is unsigned, so in a VIP pair with no link-local path and no guard the only reading at that size is the doctor's; the guard reads the peer as down, as before, and a raised alarm stays up. (b) The guard does not run in a VIP pair yet (R-HA-33 gap), so the `channel` and `ll:` sources exist there when it does; until then `dmzctl doctor` is the measure. (c) The threshold is a constant, not a `gateway.yml` key (`reference/gateway.schema.json` is the owner's). (d) The rig block is written, not run.

**R-HA-40** (built, gap; TestShaping_RHA40_OnlyTheActiveNodeShapes, TestShaping_RAPPLY60_HandlerRunsTheScript; Q-NET-5) **Only the active node shapes the WAN.** With `wan.shaping` set in a pair (VIP or shared WAN), no boot unit starts the shaper; `notify.sh` calls `/usr/lib/dmz/shaping.sh role "$STATE"` on every VRRP state change, in the shared-WAN case after the WAN pivot (`wan.sh`) and before the conntrackd handling: `MASTER` applies the qdiscs and the IFB device, `BACKUP`, `FAULT` and `STOP` remove them. A failover therefore re-applies within the same role-change hook, and a node that loses the role stops shaping in it. The script is idempotent and a few `tc` calls, so the role-change rate limit (R-HA-30) bounds it with the role changes themselves; a failing script is logged (`dmz-ha`) and does not fail the hook. An apply on a pair runs `shaping.sh reapply`, which follows `/run/dmz/ha.state` (MASTER shapes, anything else does not). `dmzctl shaping status` shows the node's role and whether its qdiscs are as that role requires (R-CLI-50). **Gap:** `dmzctl ha status` does not show the shaper (use `dmzctl shaping status`); a node whose keepalived starts MASTER at boot shapes from the first notify, not from the first packet.
