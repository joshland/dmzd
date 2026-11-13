# Alert catalogue

The catalogue of record: every `AL-*` id that dmzd's code raises, in `dmzd` (the alert engine, `internal/alerts`) or in `dmzctl doctor`
(`internal/ctl/doctor`). `TestCatalogue_ListsEveryAlertIdInCode` (internal/alerts) extracts the ids from the non-test Go code and fails when one
is missing from the table below, so a new id is added here in the same commit that raises it. The requirement ids are in [spec/](spec/); how alerts are
exported (`dmz_alert_firing`, `GET /v1/alerts`, Alertmanager) is in [OBSERVABILITY.md](OBSERVABILITY.md); the HA ones are described for operators in
[HA-SETUP.md](HA-SETUP.md).

Class: a *problem* resolves by itself when the condition goes away; a *defect* is a bug or a broken invariant and stays until acknowledged. `for` is the
hold: the condition must last that long before the alert fires. "Engine" means raised on every collection by the daemon (`GET /v1/alerts`, the metrics and
the journal show it); "doctor" means `dmzctl doctor` raises it (a defect finding exits 2, a warning exits 1).

| id | class | severity | condition | for | requirement | handled in | what to do |
|---|---|---|---|---|---|---|---|
| AL-SVC-1 | problem | critical | a service dmzd manages is not active (`dmz_service_active` is 0); the subject is the unit | 10 s | R-APPLY-24 | engine, `alerts.ServiceDown` | `journalctl -u <unit>`; `dmzctl apply` converges the unit again |
| AL-WAN-1 | problem | critical | the WAN interface is gone or has no carrier | 5 s | | engine, `alerts.WANLink` | cable, upstream device, or the interface name in the config |
| AL-CT-1 | problem | warning | the connection tracking table is over 80 % full; new connections are dropped when it is full | 60 s | | engine, `alerts.ConntrackFull` | raise `nf_conntrack_max` (a `sysctl` key) or find the flood |
| AL-HA-2 | defect | (doctor, exit 2) | the HA link is broken but the peer is alive on another path: guard phase `link_down`, this node holds and does not contest the VIP | 0 | R-SW-9 | doctor (`ha.guard`) | repair the HA link |
| AL-HA-6 | defect | critical | the `ha_leak` counter rose: HA signalling tried to leave on the shared WAN and was dropped | 0 | R-SW-2 | engine, `alerts.HALeak` | a bug in the ruleset or a mis-set `ha.link`; report it with the plan |
| AL-HA-11 | problem | warning | a tunnel's public key differs from the HA peer's, or the peer does not have it | 60 s | Q-HA-8 | engine (`alerts.HAKeyConds`), doctor | the admin fixes the key by hand (`dmzctl vpn key`, the key sync) |
| AL-HA-14 | defect | (doctor, exit 2) | a shared LAN zone key (`dhcp`, `domain`, `dns`, `to_local`, `to_wan`, `ipv6.ra`) differs from the HA peer's | 0 | Q-HA-11 | doctor (`ha.zones <zone>`) | make them equal: push the sync from the node that is right |
| AL-HA-15 | problem | warning | a shared section (`firewall`, `vpn`, `dns`, `monitor`, `performance`) differs from the peer's; not raised while `dmzctl ha sync off`, nor while the two nodes run different dmzd builds (a rolling upgrade, R-HA-31) | 3 min | Q-HA-12 | engine (`alerts.HADriftConds`), doctor as a defect (`ha.drift <section>`) | push the sync from the node that is right |
| AL-HA-16 | problem | warning | the last config push or key sync to the peer failed, or (subject `version`) the peer's pair protocol version is outside the N/N-1 window (R-HA-31); the reason is the message the failure was recorded with; not raised while sync is off | 0 | Q-HA-12 | engine (`alerts.SyncFailConds`), doctor as a defect (`ha.sync <kind>`) | the message says what was expected, what happened and what to do |
| AL-HA-17 | problem | warning | `ha maintenance on` has stayed on for more than 4 h; dmzd never switches it off by itself; the subject is `maintenance` | 0 | R-CLI-39, Q-APPLY-11 | engine (`alerts.MaintenanceLongConds`) | `dmzctl ha maintenance off`, or finish the work; a scheduled window (R-CLI-40) is the planned way to keep it on on purpose |
| AL-HA-20 | problem | critical | this node is in VRRP state FAULT and carries no traffic | 5 s | | engine, `alerts.HAFault`; doctor (`ha.vrrp`) | `journalctl -u keepalived`; check the tracked interfaces |
| AL-HA-25 | problem | warning | a heartbeat path, the HA link, the overlay or a WAN link is flapping (damped: held not-up for decisions while its penalty is above the reuse threshold), or every heartbeat path is untrusted and the node keeps its role; the subject is the path or `all paths` | 0 | R-HA-25 | the guard (`internal/ha/damping.go`) logs `alarm AL-HA-25 raised/cleared`, lists it in the `damping.alarms` of `/run/dmz/ha.guard`; `dmzctl doctor` check `ha.flap` | find the link that bounces (cable, port, switch); `dmzctl ha status` shows the penalty and the time to reuse |
| AL-HA-30 | problem | critical | the role-change rate limit tripped: N role changes within M minutes, so this node no longer initiates failover until the cool-down ends or the operator resets it | 0 | R-HA-30 | the guard logs `alarm AL-HA-30 raised/cleared`, lists it in `damping.alarms`; `dmzctl doctor` check `ha.rolerate` | find what moves the role (a crash loop, a flapping health check, `dmzctl ha history`); `dmzctl ha rate-reset` after the cause is fixed |
| AL-APPLY-1 | problem | warning | an applied configuration is unconfirmed and rolls back in under 60 s | 0 | R-APPLY-52 | engine, `alerts.ApplyExpiring` | `dmzctl confirm`, or let it roll back |
| AL-APPLY-2 | problem | critical | the state of an earlier apply is unreadable, so applies are refused | 0 | R-APPLY-55 | engine, `alerts.ApplyStateCorrupt` | see the journal for the file; remove `pending.json` and `snapshot.json` in `/var/lib/dmz/apply`, restart dmzd |
| AL-WG-1 | problem | critical | a tunnel's private key is missing (`/etc/dmz/wg/<tunnel>/private.key`): the tunnel cannot come up | 0 | | engine (`alerts.WGKeyConds`), doctor defect | restore the key from the HA peer (`dmzctl bootstrap --join`) or make a new one with `dmzctl vpn key` on the node that owns the tunnel |
| AL-WG-2 | problem | critical | a tunnel's private key is not mode 0600 | 0 | | engine, doctor defect | `chmod 0600` and `chown root:root`; a key that was readable may be compromised |
| AL-WG-3 | problem | warning | a tunnel's public key is missing (`public.key`) | 0 | | engine, doctor warning | recreate it from the private key (`wg pubkey`) and check it against the peer |
| AL-SYS-1 | problem | critical | a `sysctl.dangerous` key that overrides a core feature is in effect; the subject is the key | 0 | Q-CFG-4 | engine, `alerts.SysctlConds` | remove the key from `sysctl.dangerous`, or accept the risk knowingly |
| AL-NET-1 | defect | (doctor, exit 2) | a link's kernel MTU is above what the config allows: a zone, the WAN or the HA interface above its declared link's `mtu` (default 1500), a VLAN above its parent, a WireGuard tunnel or overlay above its underlay minus 60 (IPv4) or 80 (IPv6), a 6in4 tunnel above `wan.ipv6.tunnel.mtu` or the WAN MTU minus 20; the subject is `mtu.link <interface>` | 0 | R-DOC-1 | doctor (`mtu.link <interface>`) | set the MTU on the link (or declare it under `links:` with `mtu`), or lower the tunnel's |
| AL-NET-2 | defect | (doctor, exit 2) | a DF ping sweep to one of the box's own endpoints (HA peer, overlay peer, tunnel far end, tunnel peer, WAN gateway) gets through only below the egress link's MTU: something on the path carries less than the link says | 0 | R-DOC-2 | doctor (`mtu.path <endpoint>`) | find the hop that carries less (a switch port, a tunnel, PPPoE) and set the link MTU to it |
| AL-NET-3 | defect | (doctor, exit 2) | the IPv6 internet probe over a 6in4 or Hurricane Electric tunnel gets through only below the tunnel MTU (1480 over a 1500 underlay): the tunnel's `mtu` is wrong, ICMPv6 "packet too big" is filtered, or the path is black-holed | 0 | R-DOC-4 | doctor (`mtu.internet <target>`) | check `wan.ipv6.tunnel.mtu` against the broker's value and let ICMPv6 type 2 reach the box |
| AL-NET-4 | problem | warning | a LAN zone and the WAN (or the 6in4 tunnel) have different kernel MTUs and no `tcp option maxseg size set` rule covers the path: TCP through the box depends on path MTU discovery alone | 0 | R-DOC-5 | doctor (`mtu.clamp <zone>-<egress>`) | add an MSS clamp for the path, or make the MTUs equal |
| AL-NET-5 | problem | warning | the IPv4 or native-IPv6 internet probe gets through only below the WAN's MTU (PPPoE, a tunnel upstream): clients behind the box rely on path MTU discovery or the clamp | 0 | R-DOC-4 | doctor (`mtu.internet <target>`) | set the WAN MTU to the measured value, or clamp the MSS |
| AL-NET-6 | problem | warning | a link's kernel MTU is below the configured value: it works but fragments or clamps more than needed | 0 | R-DOC-1 | doctor (`mtu.link <interface>`) | set the MTU the config names, or lower the config |
| AL-NET-7 | problem | warning | a LAN client answers DF pings only below the zone's MTU (its own MTU is lower than the zone's) | 0 | R-DOC-2 | doctor (`mtu.path LAN client <address> on <zone>`) | give the client the zone's MTU (DHCP option 26) or lower the zone's |

## Settled

- AL-HA-11 is a warning-severity problem with a 60 s hold (owner, 2026-11-02); AL-WG-1 and AL-WG-2 are critical (doctor exit 2), AL-WG-3 is a warning (exit 1).
- While sync is switched off (`dmzctl ha sync off`) neither AL-HA-15 nor AL-HA-16 is raised: the difference is intended, and the doctor and `dmzctl ha status` say so with who, when and why.
- AL-HA-11 and AL-HA-15 read the peer's digests from a cache (60 s); a peer that cannot be asked gives no condition (the doctor warns).

## Still to settle

- `ha.secret` and `ha.sync-key` are checked by the doctor for mode and presence, but have no alert id yet (a suggestion: the same shape as AL-WG-1 and AL-WG-2).
- Not built: alerts for the witness and the lease, flapping detection, a lost routing neighbour (design/bird-routing.md B10), push channels (see OBSERVABILITY.md).
