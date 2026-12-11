<!-- Q-HA-50 C, step 1 (2026-12-10): a source review of keepalived 2.4.3's VRRP, the parity checklist for keepalive-dmzd (docs/spec/ha-elector.md section 2). Written from the source by a review agent; two citations spot-checked (alloc_vrrp_evip has no family check, vrrp.c's "at least one is required"), and question 1 confirmed at runtime by tests/keepalived6/bed.sh. Rows marked NEW or differs become requirements or section 12 open points. -->

# keepalived 2.4.3 VRRP behaviour checklist (for keepalive-dmzd parity)

Source: `git clone --branch v2.4.3 https://github.com/acassen/keepalived.git`, read only, nothing built or run.
Paths are relative to `keepalived/vrrp/` unless a directory is given. Line numbers are v2.4.3 as cloned.
"unverified" means the source I read does not settle it (kernel behaviour, runtime only, or not traced).
Config keywords quoted below are the parser names (`vrrp_parser.c`, `core/global_parser.c`).

Notation: vip = `virtual_ipaddress`, evip = `virtual_ipaddress_excluded`.

Note on this tree: it contains an `auth_hmac` extension (`vrrp_auth_hmac.c`, trailer after the VIPs, `vrrp.c:315`, `852-877`, `992`, `1056`) that I do not believe is in older upstream releases. It is not analysed here; v3 standard has no authentication (`vrrp.c:3318-3322`).

---

## 1. evip (virtual_ipaddress_excluded) on an IPv6 instance

Short answer: evips are handled exactly like vips on every state transition (same add, same remove, same GARP/NA loop). The only differences are (a) they are not carried in the advert and not counted/compared by the receiver, (b) they come after the vips in every sequence, (c) the family of an evip is not checked against the instance family. An IPv4 evip on an IPv6 instance gets a gratuitous ARP, because the GARP/NA choice is made per address, not per instance.

Config acceptance
- `data.c:alloc_vrrp_vip` (vrrp_data.c:1222-1250) rejects a vip whose family differs from the instance family ("address family must match VRRP instance") and sets `vip_cnt`.
- `vrrp_data.c:alloc_vrrp_evip` (1253-1265) has **no** family check; it only de-duplicates (`vip_is_duplicate`, 1195-1209). So an IPv4 evip in an IPv6 instance is accepted. `native_ipv6` (vrrp_parser.c:`vrrp_native_ipv6_handler`) errors only if the family is already AF_INET at that point, then sets `family=AF_INET6, version=3`.
- IPv6 VRRPv3 needs at least one vip (not evip) unless `no_virtual_ipaddress`: `vrrp.c:vrrp_complete_instance` 4288-4294 ("No VIP specified; at least one is required", returns false). This is the "refuses an instance with no VIP of its own family" from Q-HA-50. `no_virtual_ipaddress` (vrrp_parser.c:1696, `VRRP_FLAG_ALLOW_NO_VIPS`) lifts it; it is incompatible with strict mode (vrrp.c:4283).
- Default device for an evip without `dev`: the instance interface (`vrrp.c:vrrp_complete_instance` 4152-4228, `ip_addr->ifp = vrrp->configured_ifp`). With `dev X` it is X (vrrp_ipaddress.c:513).
- `have_ipv4_instance` is set by the evip loop (vrrp.c:4259-4263, loop over `vip` then `evip`), so the GARP raw socket is opened even when the instance is IPv6: `vrrp_daemon.c:660-668` (`if (have_ipv4_instance) gratuitous_arp_init()`; `if (have_ipv6_instance) ndisc_init()`).
- IPv4 evips default to /32 and no broadcast, no label (`vrrp_ipaddress.c:parse_ipaddress` 404-410); write `10.0.0.1/24 dev eth1 [label ..] [brd ..]` for a real prefix. IPv6 /128 defaults to `preferred_lft 0` (deprecated), vrrp_ipaddress.c:712-717 (cache info set at 165-170); `nodad` is forced on add, vrrp_ipaddress.c:`netlink_ipaddress` 184-185.

Transition to MASTER, exact order (`vrrp.c:vrrp_state_become_master` 1886-1952, entered from `vrrp_state_master_tx` 2307-2325)
1. `vrrp_state_master_tx` first sends the advert (`vrrp_send_adv(vrrp, effective_priority)`, vrrp.c:2313). The comment (2310-2312) says the old master must remove VIPs before the GARPs, so the advert goes out before any address is added.
2. accept-mode firewall rule if `accept` is off and priority is not 255 (vrrp.c:1911, `vrrp_handle_accept_mode`, 173-185). Default: `accept` is on unless strict (vrrp.c:3600-3602), so no rule.
3. vips added in config order (vrrp.c:1913-1914).
4. evips added in config order (vrrp.c:1915-1916). Each address is one synchronous `netlink_talk` with NLM_F_ACK (vrrp_ipaddress.c:`netlink_iplist` 243-268, `netlink_ipaddress` 117-240). An already-set address is skipped (`!ip_addr->set`). `vipset=true` afterwards (1917).
5. virtual routes (1920-1921), virtual rules (1924-1925), `kernel_netlink_poll()` (1927) to drain netlink events.
6. `vrrp_send_link_update(vrrp, garp_rep)` (1929): loops `garp_rep` times, each time over **vip list then evip list** (vrrp.c:1790-1815), per address `vrrp_send_update` (1760-1788): IPv4 address -> `send_gratuitous_arp`, IPv6 address -> `ndisc_send_unsolicited_na`. The choice is `IP_IS6(ipaddress)`, not the instance family. This is the answer to "GARP for IPv4 evips on an IPv6 instance": yes.
7. delayed repeat armed: `vrrp_gratuitous_arp_thread` after `garp_delay` (1931-1933); optional refresh thread if `garp_master_refresh` > 0 (1935-1937).
8. `send_instance_notifies` (1946): notify scripts are forked after addresses and GARP.

GARP content (vrrp_arp.c:`send_gratuitous_arp_immediate` 96-163, `send_arp` 60-93)
- AF_PACKET raw socket, ARP **request** form (`ar_op = ARPOP_REQUEST`, 139) with sender IP = target IP = the VIP, sender MAC = the MAC of the address's own interface (`IF_HWADDR(ipaddress->ifp)`, 98), target MAC = link broadcast (146), Ethernet dst = link broadcast (128). No reply-form GARP is sent.
- Skipped when the base interface has IFF_NOARP (`send_gratuitous_arp` 183).
- Sent on `ip_addr->ifp`, so an evip with `dev eth1` is announced on eth1 regardless of the instance's interface.
- Rate limiting is off by default: with no `garp_interval` the `garp_rep` (default 5) copies per address go out back-to-back inside one call; see Q3.
- `garp_gna_pending` coalesces repeated requests only while an address is queued behind an interval (vrrp_arp.c:186-190).

Unsolicited NA (vrrp_ndisc.c:`ndisc_send_unsolicited_na_immediate` 124-215)
- Ethernet dst 33:33:00:00:00:01, IPv6 src = the address, dst ff02::1, hop limit 255 (`NDISC_HOPLIMIT`), ICMPv6 NA with Override flag; Router flag set when the interface forwards (rechecked every 5 s, `set_ipv6_forwarding`); Target link-layer option = interface MAC. Sent for the link-local vip too.

Transition out of MASTER (`vrrp_restore_interface` 1990-2036)
- Order: optional priority-0 advert (only if `advF`), vrules del, vroutes del, drop pending GARP queue (`vrrp_remove_delayed_arp`), then **vips deleted in config order, then evips in config order**, then accept-mode rule removal, `vipset=false`. Not reversed. (ha-elector R-ELECT-12 says reverse; that is a deliberate difference, not parity.)
- Deletion runs only `if (force || VRRP_VIP_ISSET || DONT_RELEASE_VRRP || RELEASE_VIPS)` (2014-2017), and per address only `if ip_addr->set` (or force/dont-release), vrrp_ipaddress.c:249-252.
- `netlink_ipaddress` ignores ENODEV on delete when the interface is not UP|RUNNING (vrrp_ipaddress.c:223-231).
- Notifies are sent **after** removal (`vrrp_state_leave_master` 2072, after `vrrp_restore_interface` 2071).
- The `garp_delay` thread is not cancelled on leaving MASTER, but `vrrp_send_link_update` returns at once when `vipset` is false (vrrp.c:1795-1797). A MASTER->BACKUP->MASTER flap inside `garp_delay` therefore produces an extra burst. Minor.

Startup cleanup of stale VIPs (important for a replacement)
- `vrrp_scheduler.c:vrrp_init_state` 272 calls `vrrp_restore_interface(vrrp, false, true)` (force) for every instance that does not start as MASTER: all vips and evips are deleted at start, `ENODEV` ignored (`netlink_error_ignore`, vrrp_ipaddress.c:255-262). A restart or respawn of keepalived therefore removes IPv4 evips that the previous process left, before electing.
- `vrrp.c:5307` does the same on reload for instances being removed.

Other
- IPv6 link-local vip on an IPv6 instance: added like any vip; the first vip being link local is only *required* for non-unicast instances (vrrp.c:3470-3479). With unicast there is no such check (see Q2).
- Interface down at add time: `netlink_ipaddress` returns -1 "Not adding address %s to %s since interface doesn't exist" only for a missing ifindex (vrrp_ipaddress.c:128-134); the kernel's own errors are logged, the instance does not change state.

---

## 2. IPv6 instance specifics

VRRP version and header
- IPv6 instance always VRRPv3: `vrrp_native_ipv6_handler` sets version 3; `vrrp.c:3270-3278` forces v3 (v2 + strict is refused, v2 + IPv6 ignored by `vrrp_version_handler`, vrrp_parser.c:2067-2073). Global default `vrrp_version` is 2 for IPv4 only (global_data.c:120).
- Advert header: version/type 0x31, vrid, effective priority, `naddr = vip_cnt`, `adver_int` in centiseconds (reserved bits zero), checksum field 0, then the vips only (not evips) as in6_addr, in config order: `vrrp.c:vrrp_build_vrrp_v3` 1504-1540 (IPv6 branch 1537-1540).
- Advert interval is stored in 1/100 s, valid 0.01 s to 40.95 s, rounded to 10 ms (vrrp.c:3733-3757). VRRPv2 would be whole seconds (3718-3731).

Checksum
- Kernel computes it: `IPV6_CHECKSUM` offset 6 on both sockets (vrrp_if.c:`if_setsockopt_ipv6_checksum` 1163-1180; used in `open_vrrp_send_socket` and `open_vrrp_read_socket`). The pseudo-header uses the source address the kernel selects, which is the one we bind/pktinfo to. Verification on receive is also by the kernel (a bad checksum never reaches userspace). unverified: kernel behaviour on verification, not in this source.

Source address
- Default: the first **link-local** (`ifa_scope == RT_SCOPE_LINK`), non-tentative address of the instance interface: `core/keepalived_netlink.c:ignore_address_if_ours_or_link_local` 212-250 (IPv6 non-link-scope addresses ignored, addresses equal to one of the instance's vips/evips ignored, so the link-local **VIP** is never used as source), `netlink_if_address_filter` 915-1010 (tentative skipped at 927; first one wins, `ifp->sin6_addr`; further ones go to `sin6_addr_l`). `vrrp.c:set_vrrp_src_addr` 4694-4745 copies it into `vrrp->saddr`.
- Override: `unicast_src_ip` (vrrp_parser.c:`vrrp_unicast_srcip_handler`, `VRRP_FLAG_SADDR_FROM_CONFIG`); must be the same family (vrrp_parser.c:981-988).
- No usable address: the instance is FAULT with flag `VRRP_FAULT_FL_NO_SOURCE_IP`: `vrrp_track.c:initialise_vrrp_tracking_priorities` 866-881 ("entering FAULT state (no IPv6 address for interface)"), and again if the socket bind fails (vrrp.c:`open_sockpool_socket` 2937-2944). It comes up when an address appears (`core/keepalived_netlink.c` 1010-1030, `vrrp_if.c` 1596-1600 -> `try_up_instance`).
- Source change at run time (address removed): netlink handler downs the instance `VRRP_FAULT_FL_NO_SOURCE_IP` when the used address disappears (keepalived_netlink.c:1130-1215). unverified in detail.
- Receive filter on source: when `check_unicast_src` or a peer `min_ttl/max_ttl` is set, the packet source must equal a `unicast_peer` address (vrrp.c:1324-1362, IPv6 compare by 128-bit equality, scope ignored). Default off (`vrrp_check_unicast_src`, global_data.c:124); an unlisted peer's adverts are then accepted. dmzd should set `check_unicast_src` for parity-with-intent.

unicast_peer with a link-local address
- Peer parsed by `inet_stosockaddr` (lib/utils.c:691); `alloc_vrrp_unicast_peer` (vrrp_data.c:1048-1112) requires same family as the instance, rejects duplicates, accepts `min_ttl`/`max_ttl`. I found no `%iface` scope handling; the peer's `sin6_scope_id` stays 0. unverified: whether lib/utils.c accepts `fe80::1%eth0`.
- The interface is chosen by the **instance interface**, not by the peer: send socket `SO_BINDTODEVICE` (`vrrp.c:open_vrrp_send_socket` 2761-2795, `if_setsockopt_bindtodevice`), plus `IPV6_PKTINFO` with `ipi6_addr = saddr` and `ipi6_ifindex = vrrp->ifp->ifindex` in `vrrp_build_ancillary_data` (vrrp.c:1593-1640). Kernel then resolves the scope of a scope-less link-local destination from the pktinfo/bound device (unverified: kernel behaviour; the source sets no scope for peers).
- Receive socket: raw IPv6 socket bound to `unicast_src` with `sin6_scope_id = ifindex` when that source is link-local (`open_sockpool_socket` 2920-2928), `SO_BINDTODEVICE`, `IPV6_RECVHOPLIMIT` and `IPV6_RECVPKTINFO` (2869-2874), `IPV6_FREEBIND`/`IPV6_TRANSPARENT` so the bind works before the address exists (2849-2858). One socket per (family, protocol, interface, unicast source) (`vrrp_scheduler.c:vrrp_create_sockpool` 497-545).
- A link-local `unicast_src_ip` without an interface is refused (vrrp.c:3414-3427). Unicast instance with `interface` absent needs a non-link-local source.
- Every unicast peer gets its own sendmsg per advert (vrrp.c:1748-1757); a failed send is logged, not fatal; a prio-0 send failing with ENETUNREACH on a down interface is silent.
- Receive: unicast advert on a multicast-configured IPv6 instance, or the reverse, is discarded (`vrrp_scheduler.c:1180-1190`, `vrrp.c:1262-1272`).
- Hop limit: for IPv6 the instance default is "let the kernel set it" (`vrrp.c:3299-3301`, `ttl == -1`), i.e. **not 255** unless `unicast_ttl` is set (cmsg `IPV6_HOPLIMIT`, vrrp.c:1636-1647). The 255 check is skipped for unicast (vrrp.c:1067-1070); only the optional per-peer `min_ttl/max_ttl` range applies (`check_ttl_hl`, 801-820).

First VIP not link-local
- Checked only for **non-unicast** IPv6 instances: `vrrp.c:3470-3479`: strict mode -> config error, otherwise a log line "the first IPv6 VIP address should be link local". For a unicast instance nothing is checked. So the "one IPv6 link-local VIP" in Q-HA-50 is required by the "at least one vip" rule (Q1), not by the link-local rule.
- Multiple instances: a VRID is unique per (family, interface set); unicast and multicast are separate VRID spaces; IPv4 and IPv6 may share a VRID (`vrrp.c:check_vrid_conflicts` 4748-4900). Duplicate VRIDs are allowed on the same interface with different peers (`VRRP_FLAG_UNICAST_DUPLICATE_VRID`, 4813-4830; dispatcher matches by source address, vrrp_scheduler.c:1075-1130).

Advert acceptance (all instance families) `vrrp.c:vrrp_check_packet` 927-1370
- Length check incl. Ethernet padding (1000-1030); version check (1054-1062); `naddr != vip_cnt`: counter and log only (1293-1296); per-address compare runs only when `check_vip_addr` (1297-1320), also counter and log only; then the unicast-source/TTL checks (1323-1362) which do reject. The count mismatch does **not** reject the advert: it logs (rate limited) and increments `addr_list_err` but there is no return in that branch and the function ends `return VRRP_PACKET_OK` (1367). Same for a VIP-address mismatch (1297-1320). Only length, TTL (multicast), version, authentication, unicast-source and owner-ignore failures drop an advert.
- `vrrp_state_backup` re-runs the check with `check_vip_addr = master_change || !skip_check_adv_addr` (2197-2198): the VIP list is compared only when the sender changed or `skip_check_adv_addr` is off.
- `owner_ignore_adverts` only for priority 255.

---

## 3. Timers and startup

Formulas (include/vrrp.h:507-510)
- `skew = (256 - effective_priority) * master_adver_int / 256` (v3: `pri * (adver_cs) * 625 / 16` microseconds, same thing; v2: `pri * 1 s / 256`). For a priority-255 instance with base 255 the skew uses 1 (`VRRP_TIMER_SKEW`: base owner -> `256-255`).
- `master_down = down_timer_adverts * master_adver_int + skew`, `down_timer_adverts` default 3 (`VRRP_DOWN_TIMER_ADVERTS`, include/vrrp.h:166), keyword `down_timer_adverts` (not allowed in strict mode, vrrp.c:3575-3580).
- `master_adver_int` is the local `advert_int` until a BACKUP hears an advert, then (v3) it is the master's advertised interval (`vrrp_state_backup` 2236-2243, `update_master_adver_int` 2128-2144); reset to local on becoming MASTER (1902-1908) and on leaving FAULT (2098).
- `advert_int` default 1 s (`VRRP_ADVER_DFL`, vrrp.h:165). The MASTER's next advert timer is `now + adver_int` after every `vrrp_init_instance_sands` (vrrp_scheduler.c:308-336); there is no jitter.
- Example: prio 150 vs 100 at 1 s: skew 0.414 s / 0.609 s; down interval 3.414 s / 3.609 s.

Initial state and start-up (`vrrp_scheduler.c:vrrp_init_state` 186-306)
- All instances start `INIT` and are put in BACKUP ("Entering BACKUP STATE (init)", 280) or FAULT if any fault flag is set (tracked interface down, no source IP, script in init) (283-286). `notify_backup`/`notify_fault` run at this point (293).
- `state BACKUP` (default for priority < 255): ms_down_timer = full `master_down`; it becomes MASTER only if no advert is accepted for that time (`vrrp_dispatcher_read_timeout` 894-925 -> `vrrp_goto_master` 642-648).
- `state MASTER` with priority != 255: still starts in BACKUP, but with `ms_down_timer = master_adver_int + skew_min` (`VRRP_TIMER_SKEW_MIN` = skew of priority 1 = adver/256), i.e. it listens one advert interval, then goes MASTER if nothing was heard (vrrp_scheduler.c:263-267). Only priority 255 (address owner, the default priority for `state MASTER` when no `priority` set, vrrp.c:3303-3309) is immediately MASTER (`ms_down_timer = 1`, vrrp_scheduler.c:248-250). With `state MASTER`, `nopreempt` and `preempt_delay` are cleared with a warning (vrrp.c:3541-3558).
- Two nodes cold starting together: the one with the shorter `master_down` (higher priority) times out first and becomes MASTER; the other then receives its advert before its own timer fires.
- `init_fail`: not a keepalived VRRP keyword in this tree (I found none in `vrrp_parser.c`); instances that cannot come up stay FAULT as above (no source IP, interface down, `unicast_fault_no_peer` with no peers, vrrp.c:3386-3391). `vrrp_start_delay` (global) delays all instances' initial timers and ignores received packets during the delay (`vrrp_scheduler.c:1047`, `vrrp_init_instance_sands` 315-327).
- Leaving FAULT (`try_up_instance` vrrp_scheduler.c:695-804 -> `vrrp_state_leave_fault` vrrp.c:2088-2130): goes to BACKUP with the full down timer, **never straight to MASTER**, except priority 255. For unicast instances with a saddr it first sends one gratuitous ARP/NA for **its own source address** on the base interface (vrrp_scheduler.c:773-793) so the master can reach it without ARP/ND delay.

Preempt and `preempt_delay` (`vrrp_state_backup` vrrp.c:2168-2262)
- Default: preempt on. `nopreempt` and `preempt_delay` are mutually exclusive; `preempt_delay` is refused in strict mode and with priority 255 (vrrp.c:3553-3571).
- A BACKUP accepts (refreshes its down timer from) an advert if `nopreempt` **or** `hd->priority >= effective_priority` **or** a `preempt_delay` is configured and its delay has not yet elapsed (vrrp.c:2226-2232). Otherwise (preempt on, advert from a lower priority master, delay elapsed or none) the advert is **discarded and the timer is not refreshed** ("received lower priority advert ... discarding", 2272-2282), so the BACKUP takes over when its existing down timer runs out. Worst case from the first lower-priority advert: one down interval; no immediate preemption on first sight.
- Equal priority in BACKUP is accepted (refreshes); there is no address tie-break in BACKUP, only in MASTER (Q4).
- `preempt_delay` mechanics (2249-2265): when an accepted advert has priority below ours, `preempt_time = now + preempt_delay` is started once; while `now < preempt_time` lower-priority adverts keep being accepted. After it elapses they are discarded and the node takes over. `preempt_time` is cleared on advert with priority >= ours, on entering BACKUP from MASTER (2055) and from FAULT (2104).
- Priority 0 advert in BACKUP (2209-2214): `ms_down_timer = skew` only; takes over after the skew time (e.g. ~0.4 s for prio 150), not after the full down interval.

GARP / NA tunables (`include/vrrp.h:167-170`, `core/global_data.c:104-126`, `vrrp_data.c:alloc_vrrp` 1018-1040)
| keyword (instance / global `vrrp_` prefix) | default | triggers |
|---|---|---|
| `garp_master_repeat` | 5 | copies per address in the burst at MASTER entry, back-to-back (no spacing unless `garp_interval`) |
| `garp_master_delay` | 5 s | one more burst (same `garp_master_repeat`) this long after MASTER entry; 0 disables (vrrp.c:1931-1933) |
| `garp_master_refresh` | 0 (off) | periodic burst while MASTER, first one at `garp_delay + refresh` (1935-1937, `vrrp_gratuitous_arp_refresh_thread` 671-681) |
| `garp_master_refresh_repeat` | 1 | copies per refresh burst |
| `garp_lower_prio_repeat` / `_delay` | = master repeat / delay when unset (vrrp.c:4985-4988) | MASTER receiving a lower-priority advert (Q4) |
| `garp_interval` (garp_group, or global `vrrp_garp_interval`) | 0 (off) | minimum spacing of ARPs on one interface; queues and spaces them (vrrp_arp.c:`queue_garp` 165-175, `vrrp_arp_thread` vrrp_scheduler.c:1442) |
| `gna_interval` | 0 (off) | same for NAs (vrrp_ndisc.c:`queue_ndisc`, `vrrp_gna_thread` 1467) |
- Strict mode forces `lower_prio_repeat`/`delay` to 0 (vrrp.c:3647-3665).
- `vmac_garp_intvl`: only with VMACs (Q7).
- ha-elector R-ELECT-15 describes "5 repeats one second apart, refreshed once after 5 s". keepalived's repeats are **not** one second apart by default; they are back-to-back unless `garp_interval` is set. NEW point.

---

## 4. Election

Priority
- Base priority 1..255 (`vrrp_prio_handler` vrrp_parser.c:1057); default 100 if unset, 255 if `state MASTER` unset priority (vrrp.c:3303-3309). Effective priority is clamped to [1, 254] unless base is 255 (`vrrp_set_effective_priority` vrrp_track.c:584-630). Weighted tracking cannot lower an address owner (priority 255) at all.
- VRID 1..255 per `vrrp_instance`.

BACKUP, on advert (`vrrp_state_backup` 2168-2285). Only adverts that pass `vrrp_check_packet` count.
- priority 0: `ms_down_timer = skew` (take over in ~skew).
- `nopreempt`, or priority >= ours, or preempt_delay not elapsed: accept, `ms_down_timer = master_down`, remember master address/priority, `wantstate = BACK`.
- Otherwise lower priority: discard, keep running timer (Q3).
- Adverts in INIT/FAULT are dropped before the state machine (`vrrp_scheduler.c:1147-1152`).
- Timeout -> MASTER: `vrrp_dispatcher_read_timeout` 894-925: BACKUP + timer expiry -> `vrrp_goto_master` (sets `wantstate=MAST`, `vrrp_state_goto_master` 1957-1985): state MASTER, sands = `now + adver_int`, then `vrrp_state_master_tx` sends the first advert and runs `vrrp_state_become_master` (Q1) in the same call.

MASTER, on advert (`vrrp_state_master_rx` 2366-2529)
- Returns early (-> BACKUP via FAULT path) if `wantstate == FAULT` (2381-2390).
- priority 0 received: MASTER immediately re-sends its own advert (2400-2410) and stays MASTER; no state change.
- higher priority, or equal priority and the sender's source address is numerically **greater** than ours: log, `wantstate = state = BACK`, `ms_down_timer = master_down`, remember master, return true; caller `vrrp_state_leave_master(vrrp, false)` (vrrp_scheduler.c:1204-1207) removes vips then evips and runs notify; **no priority-0 advert is sent** on this yield (advF false).
- lower priority, or equal and the sender's address numerically **smaller**: stays MASTER, sends an immediate advert unless `lower_prio_no_advert` (default off, so it does send), sends a GARP/NA burst with `garp_lower_prio_repeat` and arms a delayed repeat (2457-2479), runs `notify_master_rx_lower_pri` and writes `MASTER_RX_LOWER_PRI` to the fifo (2495-2498, `send_event_notify` vrrp_notify.c). This is the mechanism that refreshes ARP caches after a split brain.
- equal priority and equal address: warning only (2415-2417).
- `higher_prio_send_advert` (default off): MASTER also sends an advert in reply to a higher-priority or higher-address advert before yielding (2397-2402).
- A MASTER that sees another MASTER: no special case; it is just the priority/address comparison above. The yielding side is the lower (priority, address) one. There is no epoch or tie-break beyond priority then source address.
- Priority 255 (address owner) specific rogue-owner logic: 2417-2447 (two owners: the one with the higher address waits for the other to stop, else drops to 254). Not relevant unless dmzd uses 255.

Tie-break address
- `vrrp_saddr_cmp` (2332-2361) compares the packet source with `vrrp->saddr` (configured `unicast_src_ip`, else the interface's chosen address), using `inet_inaddrcmp` (lib/utils.c:917-939): 128-bit big-endian numeric compare, no scope. For unicast IPv6 this is the **link-local source address** each node sends from (not the VIP, not the peer-list address). Larger address wins.
- If `saddr` is AF_UNSPEC the compare falls back to `ifp->sin6_addr` (2349-2358).

Priority 0 on shutdown
- Sent only by a MASTER: on SIGTERM/SIGINT (`vrrp_daemon.c:vrrp_terminate_phase1` 395-470 -> `restore_vrrp_interfaces` vrrp.c:3013-3025: only `state == MASTER`, `vrrp_restore_interface(vrrp, true, false)`), on entering FAULT from MASTER (twice: once in `vrrp_state_leave_master` 2062 and again via `vrrp_restore_interface(advF=true)` 1994, `down_instance` passes advF true, vrrp_track.c:571), and in `vrrp_state_leave_fault` 2097 (wantstate FAULT while MASTER). A BACKUP sends nothing on stop. A MASTER yielding to a higher-priority advert sends no priority 0.
- Receivers treat priority 0 as "take over after skew" (above).

---

## 5. Failure handling

track_interface / track_script / track_file arithmetic
- Weight 0 (the default for `track_interface`) means "FAULT when down": instance enters FAULT, VIPs removed (`down_instance` vrrp_track.c:561-582 -> `vrrp_state_leave_master(vrrp, true)` for MASTER, `vrrp_state_leave_fault` otherwise). One fault flag is enough; each flag must clear (`try_up_instance` 695-767).
- Non-zero weight: `total_priority` adds `abs(weight) * multiplier` when up and subtracts when down (`process_if_status_change` keepalived_netlink.c:1581-1630; scripts: `process_script_update_priority` vrrp_track.c:641-690); effective priority = clamp(total, 1, 254) (`vrrp_set_effective_priority` 584-630). On change a BACKUP's `sands` is shifted by the down-timer delta (610-620); a MASTER only advertises the new value at its next send. Positive weight on a script/interface is a bonus when it is OK; negative weight is a penalty when it fails. A priority change never causes an immediate state change; the next advert exchange does.
- track_script: `vrrp_script` runs a command every `interval` (default 1 s), `timeout` default is the interval, `rise`/`fall` default 1/1, weight default 0 (`vrrp_data.c:alloc_vrrp_script` 1286-1300). Exit 0 = OK (`vrrp_script_child_thread` vrrp_scheduler.c:1271-1440). A timed-out script gets SIGTERM, then SIGKILL after 2 s each; counted as failure. Weight 0 script failure -> FAULT. The script may not overlap itself (1252-1260). Scripts initially in INIT hold the instance in FAULT until their first result (`num_script_init`, vrrp_track.c:641-660).
- track_file: file holds an integer; effective contribution is `value * weight * (reverse ? -1 : 1)`, range -254..253; reaching -254 means FAULT; weight 0 and non-zero value means FAULT (trackers/track_file.c:`process_update_vrrp_track_file_status` 684-731). Default weight 1. Read via inotify (trackers/track_file.c:845-900). dmzd's `ha.maint` -80 is a track_file with weight -80 (value-presence); `-80` arithmetic matches the clamp above.
- Sync groups: `track_*` on a group disables weights unless `sgroup_tracking_weight` (vrrp.c:4292-4316 area, `vrrp_complete_instance`). Not used by dmzd.
- Address owner (priority 255): weighted tracks are ignored and dropped (vrrp.c:4318-4380).

Carrier loss on the instance interface
- Up means `IFF_UP && IFF_RUNNING` (carrier) (`FLAGS_UP`, include/vrrp_if.h:218-219). The instance interface and the interface of **every vip/evip** are tracked with weight 0 automatically (`vrrp.c:vrrp_complete_instance` 4248-4255: `add_vrrp_to_interface(..., TRACK_ADDR)`) unless the address has `no_track` or the instance has `dont_track_primary` (only for the primary). So carrier loss on any device that holds an evip puts the instance in FAULT and removes **all** the instance's addresses, including those on the healthy device. Consequence for the LAN/WAN split: one instance per device (or `no_track` on cross-device evips) if independent failure is wanted.
- Debounce: per-interface `up_debounce_timer`/`down_debounce_timer`, default 0 (vrrp_if.c:605-606 dump; `update_interface_flags` keepalived_netlink.c:1690-1760). With a debounce timer the link-state change is delayed by that time (`seen_up` guard).
- On carrier return: `try_up_instance` -> BACKUP with full down timer (above), not MASTER.
- Interface deleted/recreated, `allow_if_changes`, dynamic interfaces: not traced (unverified).

SIGTERM versus SIGKILL
- SIGTERM/SIGINT to the parent: `vrrp_terminate_phase1`: kills scripts (SIGTERM), `restore_vrrp_interfaces` (MASTER instances: priority-0 advert then VIP removal, Q4/Q1), stops track files, removes static addresses/routes, `notify_shutdown()` (vrrp_notify.c, all instances to STOP, `notify_stop` scripts, run through `system_call_script` with a 1 s child timer, i.e. waited briefly), then waits 1 s (`vrrp_shutdown_timer_thread`) before exit. Opt-out `--dont-release-vrrp` / `-V` leaves VIPs (`DONT_RELEASE_VRRP_BIT`, vrrp_daemon.c:274, 441).
- SIGKILL of the VRRP child: nothing runs; **vips and evips stay on the interface**, adverts stop, the peer takes over after its down interval, creating a duplicate address until someone deletes it. The parent (core/main.c) respawns the child (`vrrp_daemon.c:vrrp_respawn_thread` 954-973, with `calc_restart_delay` back-off); the new child's `vrrp_init_state` force-deletes the leftover addresses (Q1) and starts in BACKUP.
- SIGKILL of the parent: the child has `prctl(PR_SET_PDEATHSIG, SIGTERM)` (vrrp_daemon.c:1071) and so terminates **gracefully** (same as SIGTERM: prio 0, VIPs removed). Not a hard-kill path. Kernel kill of both (OOM, power) leaves the addresses.
- SIGHUP reload keeps MASTER instances (`reload_master`, vrrp_scheduler.c:316-317) and re-evaluates addresses (vrrp.c:5377-5425). Not traced further (unverified).

Address removal on stop: Q1 plus STOP notify after removal (notify_shutdown runs after `restore_vrrp_interfaces`).

---

## 6. Notify

- Per-instance keywords: `notify_master`, `notify_backup`, `notify_fault`, `notify_stop`, `notify_deleted`, generic `notify`, `notify_master_rx_lower_pri` (vrrp_parser.c:2389-2395), plus `notify_priority_changes` (fifo only), `notify_fifo`.
- Arguments: `notify_<state>` scripts get **no** extra arguments; the generic `notify` script is called as `script INSTANCE <name> <MASTER|BACKUP|FAULT|STOP|DELETED> <effective_priority>` (`notify_script_exec` vrrp_notify.c:~140-175). `notify_deleted` unset falls back to FAULT on reload deletion.
- Order within one transition (`send_instance_notifies` vrrp_notify.c): `notify_<state>` first, then the generic `notify`, then the notify fifo line (`INSTANCE "name" STATE prio`), then D-Bus, SNMP, SMTP. All inside the same call, after the address work of that transition (Q1, Q4).
- Synchronous or not: **forked, not awaited.** `notify_exec` = `system_call_script(NULL, NULL, NULL, 0, script)` (lib/notify.c:308-311): `fork()`, parent returns immediately, child does `setpgid`, drops to `script_user`, `execve`. No timeout, no kill, no output capture. Two quick transitions can run scripts concurrently and out of order. keepalived never learns the exit status.
- STOP is the exception: run with a child timer of 1 s (`system_call_script(master, child_killed_thread, NULL, TIMER_HZ, script)`, vrrp_notify.c:`send_instance_notifies`, `notify_script_exec`), and the daemon's shutdown timer waits up to 1 s (`vrrp_shutdown_timer_thread`) with a SIGKILL backstop at +0.1 s (`vrrp_shutdown_backstop_thread`, vrrp_daemon.c:364-392).
- Script security: scripts that are not executable or are writable by others are disabled unless `enable_script_security` handling says otherwise (vrrp.c:`check_vrrp_script_security` 213-262). Relevant when dmzd installs its notify.sh.
- Notifications are also sent at startup for the initial BACKUP/FAULT state (vrrp_scheduler.c:293), and for a sync group before its members.
- `MASTER_RX_LOWER_PRI` is an event, not a state: only to `notify_master_rx_lower_pri` and the fifo (vrrp_notify.c:`send_event_notify`).
- A transition does not wait for the script, so a script that is slow is not a failover latency issue in keepalived. ha-elector R-ELECT-19 (notify after state files, same argument) does not say whether native notify is awaited. NEW.

---

## 7. Other things a reimplementation must match

- **Modes**: `accept` (default on unless strict; `accept off` installs an nftables/iptables rule dropping traffic to the VIPs while MASTER, vrrp_firewall.c, vrrp.c:173-185 `vrrp_handle_accept_mode`), `strict_mode`/`vrrp_strict` (refuses unicast on multicast-capable interfaces vrrp.c:3402-3410, forces `garp_lower_prio_repeat 0`, rejects preempt_delay, `down_timer_adverts`, no_virtual_ipaddress). dmzd would not use strict mode with unicast.
- **nftables/iptables**: only for `accept off` and VMAC; default table name `keepalived` (`DEFAULT_NFTABLES_TABLE`). Off by default; `have_firewall` check vrrp.c:4109-4135.
- **VMAC / ipvlan**: `use_vmac [name]`, `vmac_xmit_base`, `use_vmac_addr`; creates macvlan `vrrp.<vrid>` (IPv6: `vrrp6.<vrid>` second try; name prefix `vmac_prefix`), MAC 00:00:5e:00:01:<vrid> (IPv4) / 00:00:5e:00:02:<vrid> (IPv6) (vrrp.c:`create_vmac_name` 3181-3230, `if_get_by_vmac` vrrp_if.c:130-160). The VIPs go on the macvlan; adverts sent from it unless `vmac_xmit_base`; GARP/NA use the VMAC's MAC. `vmac_garp_intvl` (global `vrrp_garp_extra_if`, default 0) re-announces on extra interfaces. rp_filter is changed for the base interface (`restore_rp_filter`). Not used by dmzd today (R-ELECT-25 keeps it).
- **Multiple instances per interface**: allowed with distinct VRID per family (vrrp.c:`check_vrid_conflicts` 4748). All instances of one interface/family/source share one raw socket and demux by VRID (`vrrp_scheduler.c:vrrp_dispatcher_read` 932-1219). The dispatcher handles at most one advert per VRID per wake-up (rx_vrid_map, 952, 1069).
- **Sync groups** (`vrrp_sync_group`, vrrp_sync.c): members move MASTER/BACKUP/FAULT together; a member in FAULT drags the group; `vrrp_sync_can_goto_master`. Not used by dmzd; its R-ELECT equivalent is "one elector, several VIP sets".
- **Advert receive budget**: unknown VRIDs ignored (log only with `log_unknown_vrids`).
- **DAD**: `nodad` forced on every IPv6 address add (vrrp_ipaddress.c:184-185); `preferred_lft 0` default for /128 (see Q1). R-ELECT-14 says "never deprecated while held": keepalived's default deprecates /128 VIPs; parity needs `preferred_lft forever` or an explicit decision.
- **Address flags and cache info**: `scope`, `label`, `brd`, `peer`, `home` etc. in `ip_address_t` (vrrp_ipaddress.c:500-690).
- **IPv6 source address of the VIP traffic is not selected by keepalived**; the VIP, being /128 and deprecated, is not chosen by the kernel as a source for new flows (the stated reason in the code comment, vrrp_ipaddress.c:150-158).
- **Route/rule VIPs** (`virtual_routes`, `virtual_rules`) are added after addresses and removed before them (Q1).
- **Static addresses/routes** outside VRRP are separate (`static_ipaddress`). Not used by dmzd.
- **Timers use a monotonic scheduler with microsecond resolution**; the advert timer is re-armed after every received advert in MASTER unless `lower_prio_no_advert` is true (vrrp_scheduler.c:1210-1214).
- **Checksum compat flags** (`old_unicast_chksum`, `v3_checksum_as_v2`) are IPv4-only quirks.
- **Statistics/SNMP/DBus/JSON** (`vrrp_print.c`, `vrrp_json.c`, `vrrp_dbus.c`, `vrrp_snmp.c`): per-instance counters (adverts sent/received, priority-zero, address-list errors). The dmzd equivalent is `dmzctl ha status` (R-ELECT-20).
- **DEPENDS on kernel**: IPv6 VRRP is IP protocol 112 over a raw socket; the firewall must admit proto 112 from fe80::/10 on the instance interface (not a keepalived behaviour but a deployment requirement; dmzd's nftables ruleset has to render it).
- **Priority 255 / owner logic**: skipping unless dmzd uses it.
- **Delayed start** (`vrrp_start_delay`): see Q3.
- **Netlink events observed**: keepalived listens to RTM_NEWLINK/DELLINK/NEWADDR/DELADDR (core/keepalived_netlink.c:`kernel_netlink_init`), so a VIP deleted by someone else while MASTER is noticed for tracked-address purposes only for `VRRP_FAULT_FL_NO_SOURCE_IP` (the source address). A VIP removed externally is **not** re-added (no drift repair; `vipset` stays true). R-ELECT-12 drift repair is a NEW capability. unverified for VIP-address-delete events in `netlink_if_address_filter` (line 1040-1050 `reset_link_local_address`), which only concerns VMAC link-local addresses.

---

## Parity table

| behaviour | keepalived 2.4.3 | covered by ha-elector.md requirement (id) or NEW |
|---|---|---|
| evip added in config order after vips, same netlink path | `vrrp.c:1913-1916` | R-ELECT-12 (order stated for dmzd VIPs; evip-vs-vip split not needed natively) |
| evip removed in same (not reverse) order, after priority-0 and routes | `vrrp.c:2014-2036` | R-ELECT-12 says **reverse**: deliberate difference, record it |
| GARP for IPv4 evip on an IPv6 instance | yes, per-address family (`vrrp.c:1760-1788`) | R-ELECT-15 (per VIP family); NEW only as a test case: "IPv6 control plane, IPv4 VIP announced" |
| unsolicited NA for IPv6 VIPs incl. link-local VIP | yes, Override, ff02::1, hlim 255 | R-ELECT-15 |
| GARP form | ARP **request** only, sender IP = target IP, target MAC broadcast | R-ELECT-15 says request and reply form: superset, OK |
| GARP schedule | 5 copies back-to-back, +5 s another 5, no refresh | R-ELECT-15 says one second apart: **differs**; NEW decision (which one is the parity claim) |
| advert before VIP add on takeover | yes (`vrrp.c:2313`, comment 2310) | partly R-ELECT-9/19; the "advert first so old master drops VIPs" ordering is NEW |
| lower-priority advert seen by MASTER: reply advert + GARP burst + delayed burst + `notify_master_rx_lower_pri` | `vrrp.c:2457-2498` | R-ELECT-9 (epoch yields) and R-ELECT-27 (burst) partly; the ARP-cache refresh on **seeing** a lower master is NEW |
| MASTER yields on higher priority or equal priority with higher source address; BACKUP never tie-breaks | `vrrp.c:2495-2520`, `2226-2232` | R-ELECT-6 (node id ties), R-ELECT-9 (epoch first) - different rule, accepted |
| MASTER yield sends no priority-0 advert | `vrrp.c:vrrp_state_leave_master(advF=false)` | R-ELECT-9 ("announce BACKUP"): differs, stricter |
| priority 0 advert only from MASTER on stop/FAULT; receiver takes over after skew | `vrrp.c:1990-1996`, `2209-2214` | R-ELECT-11 (stop advert); FAULT-also-sends is NEW |
| double priority-0 on MASTER->FAULT | `vrrp.c:2062`, `1994` | not needed; note only |
| BACKUP discards lower-priority advert without refreshing, takes over at old timer | `vrrp.c:2272-2282` | R-ELECT-8 (preempt), but no immediate preempt on first sight is NEW; ha-elector says "after preempt_delay of seeing" |
| `nopreempt` accepts any advert | `vrrp.c:2226` | R-ELECT-8 |
| `preempt_delay` semantic (lower adverts accepted for delay, then takeover at timer) | `vrrp.c:2226-2265` | R-ELECT-8 (stated differently; result is delay + up to one down interval in keepalived) |
| skew formula `(256-prio)*adv/256`; down = 3*adv + skew | `include/vrrp.h:507-510` | R-ELECT-7/8 ("dead interval"); formula NEW unless R-ELECT-7 adopts it |
| advert interval default 1 s, 10 ms granularity, adopted from master in v3 | `vrrp.c:3733-3757`, `2236-2243` | R-ELECT-7/section 12 (1 s default); master-adopted interval NEW |
| start in BACKUP, wait one full down interval; `state MASTER` non-owner waits adver+skew_min | `vrrp_scheduler.c:248-270` | R-ELECT-5 (startup grace three dead intervals, never MASTER at start): **differs** |
| start: all stale VIPs/evips force-deleted | `vrrp_scheduler.c:272`, `vrrp_ipaddress.c:255-262` | R-ELECT-12 (drift repair on start): covered |
| after FAULT recovery, BACKUP not MASTER | `vrrp.c:2088-2130` | R-ELECT-5 (implicit) |
| unicast NA/ARP for own source on FAULT recovery | `vrrp_scheduler.c:773-793` | NEW (minor) |
| tracked interface carrier loss -> FAULT, remove all addresses of the instance | `vrrp.c:4248-4255`, `keepalived_netlink.c:1581-1630` | R-ELECT-16 |
| every VIP/evip device is implicitly tracked (weight 0), `no_track` opt-out | `vrrp.c:4248-4255`, `vrrp_ipaddress.c:630` | R-ELECT-16 lists devices; the per-address `no_track` option and "one device kills the whole instance" is NEW |
| interface flap debounce (default 0) | `keepalived_netlink.c:1690-1760` | NEW (R-HA-25 damping is different) |
| weighted tracks: total += weight, clamp [1,254]; weight 0 = FAULT | `vrrp_track.c:584-690`, `trackers/track_file.c:684-731` | R-ELECT-6, R-ELECT-18 |
| track_script: interval 1 s, rise/fall 1/1, timeout kill TERM then KILL after 2 s each, init holds FAULT | `vrrp_scheduler.c:1242-1440`, `vrrp_track.c:641-660` | R-ELECT-18 (fixed inputs only; arbitrary scripts are open, section 12) |
| track_file via inotify, value*weight, -254 = FAULT | `trackers/track_file.c:845-900` | R-ELECT-18 |
| priority 255 owner semantics (ignores weights, rogue-owner logic) | `vrrp.c:2417-2447`, `4318-4380` | NEW (dmzd does not use 255; state as not supported) |
| priority change takes effect on next advert; BACKUP timer shifted by delta | `vrrp_track.c:610-620` | R-ELECT-7 (adverts carry effective priority); timer shift NEW |
| SIGTERM: prio 0, remove VIPs (MASTER only), notify STOP, 1 s grace | `vrrp_daemon.c:395-470` | R-ELECT-11, R-ELECT-19 |
| SIGKILL of VRRP child leaves addresses, respawn force-deletes them | `vrrp_daemon.c:954-973`, `vrrp_scheduler.c:272` | R-ELECT-13 (lease) addresses the leave-behind; respawn semantics NEW |
| parent killed -> child gets SIGTERM, graceful | `vrrp_daemon.c:1071` | R-ELECT-13 (guard death); NEW as parity item |
| notify order: addresses, GARP, then fork notify scripts; leave: remove, then notify | `vrrp.c:1946`, `2071-2072` | R-ELECT-19 |
| notify fire-and-forget (fork, no wait, no timeout), STOP waited 1 s | `lib/notify.c:308`, `vrrp_notify.c` | NEW (R-ELECT-19 silent on blocking) |
| generic `notify` args `INSTANCE name STATE prio`; `notify_<state>` no args | `vrrp_notify.c:notify_script_exec` | R-ELECT-19 ("same argument keepalived passes"): arguments differ per keyword, check dmzd's notify.sh uses which |
| `MASTER_RX_LOWER_PRI` event and fifo lines | `vrrp_notify.c` | NEW |
| IPv6 instance forced VRRPv3, centisecond interval, checksum by kernel | `vrrp.c:3270-3278`, `vrrp_if.c:1163-1180` | R-ELECT-2 (own frame, not VRRP): N/A for native; relevant only for interop mode R-ELECT-23 |
| IPv6 source = first non-tentative link-local of the interface, never a VIP | `keepalived_netlink.c:212-250`, `915-1010` | R-ELECT-2 (link-local heartbeat): selection rule NEW |
| no source address -> FAULT `NO_SOURCE_IP`, recovers when address appears | `vrrp_track.c:866-881`, `vrrp_if.c:1596-1600` | NEW |
| unicast peer scope from instance interface, not from the peer | `vrrp.c:1593-1640`, `2761-2795` | R-ELECT-17 (segments on named devices) |
| hop limit not 255 for unicast, 255 check skipped | `vrrp.c:3299-3301`, `1067-1070` | R-ELECT-21 (auth replaces it); `check_unicast_src` default off: NEW "reject unknown source" |
| first IPv6 vip must be link-local only for multicast | `vrrp.c:3470-3479` | n/a to native; bridge config note |
| VRID per family and per interface; v4 and v6 may share a VRID | `vrrp.c:4748-4900` | NEW (bridge config note: vrid choice) |
| `naddr` / VIP-list mismatch is logged and counted, advert still processed | `vrrp.c:1293-1320`, `1367` | NEW (a peer with a different vip list is still obeyed) |
| accept mode / firewall rule dropping VIP traffic on non-owner | `vrrp.c:173-185` | NEW (dmzd does not use it; document as off) |
| use_vmac | `vrrp.c:3181+`, `vrrp_vmac.c` | R-ELECT-25 |
| >2 routers per VRID | any number of peers; priority then address | R-ELECT-26 |
| IPv6 /128 vip default preferred_lft 0 (deprecated), nodad forced | `vrrp_ipaddress.c:184-185`, `712-717` | R-ELECT-14 says never deprecated: **differs** from keepalived default |
| VIP removed externally while MASTER is not repaired | no repair path found (`vipset` unchanged) | R-ELECT-12 (drift repair): native does more; unverified for delete events |
| sync groups | `vrrp_sync.c` | NEW (open point, section 12 list "several independent VRRP instances in one node") |
| smtp_alert, SNMP, D-Bus | `vrrp_notify.c`, `vrrp_snmp.c`, `vrrp_dbus.c` | not used by dmzd; no requirement needed |
