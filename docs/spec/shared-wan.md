# SW. HA with a shared WAN port: one MAC, one DHCP address (R-SW-1 to R-SW-22)

R-SW-1 to R-SW-22 keep their numbers and their text
wherever dmzd does the same; where dmzd differs, the text says what dmzd does and names the decision. R-SW-34 and R-SW-35 are new in dmzd. The single-ip lease (R-SW-23 to R-SW-33),
the link-local transport and the pairing of the nodes (R-SW-36 to R-SW-40) are in [shared-wan-lease.md](shared-wan-lease.md). Evidence: goldens (`gateway-ha-shared-wan`,
`gateway-ha-shared-wan-lab`, `gateway-ha-shared-wan-secondary`), the error cases `sw-*` of `reference/golden_errors`, Go tests by name, rig phase W (`tests/rig/suite_w.py`, block ids
`W.SW<n>.*`). Times are seconds, wall clock on the node unless said otherwise.

Contracts: [ha-guard](../contracts/ha-guard.md) (the sync channel, the control socket, the status JSON, the takeback state file, the lease env file, the runtime files, the pivot
record and the guard's log lines: 11.10), [ha-state](../contracts/ha-state.md) (`/run/dmz/ha.state`, `/run/dmz/ha.maint`), [ha-lease](../contracts/ha-lease.md) (the
link-local heartbeat and, planned, the lease). The static-VIP HA that this mode changes is [ha.md](ha.md) (R-HA-17 lists the changes).

In dmzd the guard is the Go program `dmz-ha-guard` (`cmd/dmz-ha-guard`, packages `internal/ha` for the decisions and `internal/haguardd` for the daemon); the rendered scripts
(`wan.sh`, `dhcpcd-hook.sh`, `wan-check.sh`, `notify.sh`) are unchanged byte for byte (goldens).

**Goal.** An HA pair behind a residential ISP gateway that lets exactly one MAC and one (DHCP) address through: a cable modem
that locks to the first CPE MAC, an ONT with a MAC binding, a provider router in bridge mode. The ISP side must only ever see one
MAC, one address and no HA signalling.

**Non-goals.** No effect on single nodes or on HA with a static WAN VIP (R-SW-12). No IPv6 on the shared WAN in schema 1 (DHCPv6/PD is open, see [ipv6.md](ipv6.md)); a 6in4
tunnel on top of the DHCP address is built in schema 2 (11.13 item 3). HA with a `bird` WAN is a separate item (11.13; accepted in schema 2 but never rig-tested, [ha.md](ha.md) R-HA-22).

## 11.1 Config

```yaml
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}   # the physical WAN NIC (the underlay). `wan.link:` is refused with ha.wan.shared
  name: wan0                           # the SHARED device: a macvlan that exists only on the active node
  mode: gateway
  address: dhcp                        # required with ha.wan.shared
  dhcp_servers: [100.64.77.1]          # optional, any DHCP WAN (not only shared): see "wan.dhcp_servers" below
lan: {...}                             # unchanged, LAN VIP as today
ha:
  enabled: true
  role: primary                        # primary | secondary (the preferred node is the primary)
  interface: {...}                     # dedicated HA link, unchanged
  peer: 10.254.0.2                     # peer on the HA link, unchanged
  vip: {lan: 10.10.0.1/24}             # vip.wan is FORBIDDEN with wan.shared (the DHCP address is the shared address)
  vrid: 10                             # default 10 (as without shared)
  wan:
    shared: true                       # boolean; the only key allowed under ha.wan unless true
    mac: "aa:bb:cc:dd:ee:99"           # optional: the MAC the ISP sees. Default: 02:dd:7a:00:<vrid as 2 hex digits>:01
    underlay_name: wan0p               # optional, default "<wan.name>p": the name the physical NIC gets
    underlay_address: 10.77.5.160/24   # optional, LAB/management only (a CIDR on the physical NIC)
    underlay_gateway: 10.77.5.1        # optional, LAB/management only; metric 1000 default route on the underlay
    underlay_routes: [10.77.0.0/16]    # optional, LAB/management only: networks that always go via underlay_gateway
  peer_lan: 10.10.0.3                  # required: the peer's own LAN address (second heartbeat path)
  witness: 10.10.0.5                   # optional: a LAN host that breaks ties when the peer is silent on both paths
  takeback:                            # optional block; every key optional
    mode: delay                        # delay (default) | manual | window
    delay: 300                         # seconds, default 300 (mode delay)
    window: "03:00-04:00"              # HH:MM-HH:MM local time, may wrap midnight (mode window; required then)
    max: 3                             # automatic takebacks allowed per `period`, default 3
    period: 3600                       # seconds, default 3600
  sync_port: 7307                      # optional, default 7307: the HA sync channel (11.3), on the HA link only
  sync_key_file: /etc/dmz/ha/sync.key  # required: HMAC key of the channel
```

Schema 2 adds `ha.link` (the link-local mode) and `ha.peer_key` (a pre-seeded pin): [shared-wan-lease.md](shared-wan-lease.md) R-SW-37.

**Model defaults** (what the model resolves): `mac`, `underlay` (`<wan.name>p`), `peer_lan`, `witness` (none), `underlay_addr`/
`underlay_gateway` (none), `underlay_routes` (empty), `takeback_mode` `delay`, `takeback_delay` 300, `takeback_window` none, `takeback_max` 3,
`takeback_period` 3600, `sync_port` 7307, `sync_key_file`. The MAC is normalised to lower-case colon form.

**R-SW-1** (built; TestGoldenErrors, TestPeerLanV1StillNeedsShared; golden_errors `sw-conflicts`, `sw-links`, `sw-mode`, `sw-not-shared`, `sw-underlay` to
`sw-underlay5`, `sw-wan-not-mapping`, `wan-dhcp-servers`) Validation shall be as in the table below. Errors are strings `<path>: <text>`; dmzd produces the same *path*, the same condition
and these texts (the reference error lists are matched byte for byte). **Schema 2 differs in one row** (DEVIATIONS row "Direction 2026-10-30", S6): `wan.ipv6` is accepted on a shared WAN when it
is a 6in4 tunnel (`wan.ipv6.mode: tunnel`; `wan.ipv6.tunnel.local_ipv4` must be `auto` or left out, `wan.ipv6.tunnel.update` is required, `ha.vip.wan` is not needed; the errors name those keys);
a schema 1 document keeps the refusal below.

| Condition | Error text (fragment) |
|---|---|
| `ha.wan` not a mapping, unknown key under `ha.wan` / `ha.takeback` | the generic unknown-key error of the schema (`ha.wan`, `ha.takeback` are key sets) |
| `ha.wan.shared` not a boolean | `ha.wan.shared: must be true or false` |
| any other `ha.wan.<k>` while `shared` is not true | `ha.wan.<k>: only with ha.wan.shared: true` |
| any of `peer_lan witness takeback sync_port sync_key_file` under `ha` while `shared` is not true | `ha.<k>: only with ha.wan.shared: true` |
| `wan.mode` is not `gateway` | `ha.wan.shared: needs wan.mode 'gateway'` |
| `wan.address` is not `dhcp` | `ha.wan.shared: needs wan.address: dhcp (the DHCP address is the shared address)` |
| `ha.vip.wan` set | `ha.vip.wan: not allowed with ha.wan.shared (the DHCP address is the shared WAN address)` |
| `wan.link` set | `wan.link: not allowed with ha.wan.shared (the WAN is matched by wan.match; ...)` |
| `wan.secondary` set | `wan.secondary: not allowed with ha.wan.shared` |
| `wan.ipv6` present (any value; schema 1 only, see above) | `wan.ipv6: not allowed with ha.wan.shared yet (no IPv6 on the shared WAN, ...)` |
| `ha.vip.secondary[i]` not inside the LAN network | `ha.vip.secondary[i]: <v> is not on the LAN; WAN-side shared addresses are not allowed with ha.wan.shared` |
| `underlay_name` not an interface name (<= 15 chars, the schema's IFNAME rule) | `ha.wan.underlay_name: invalid interface name '<n>' (at most 15 characters; ...)` |
| `underlay_name` equals `wan.name` | `ha.wan.underlay_name: must differ from wan.name`; and the three names wan, lan, ha plus the underlay must all be distinct: `interfaces: wan/lan/ha names must be distinct` |
| `underlay_address` not an interface CIDR | the parse error of `ha.wan.underlay_address` |
| `underlay_gateway` without `underlay_address` | `ha.wan.underlay_gateway: needs ha.wan.underlay_address` |
| `underlay_gateway` outside the underlay network / equal to the address | `ha.wan.underlay_gateway: <g> is outside <net>` / `... same as ha.wan.underlay_address` |
| `underlay_routes` without `underlay_gateway` | `ha.wan.underlay_routes: needs ha.wan.underlay_gateway` |
| `underlay_routes` not a non-empty list | `ha.wan.underlay_routes: must be a non-empty list of CIDRs` |
| a route is `/0` | `ha.wan.underlay_routes[i]: not the default route (the shared WAN carries it)` |
| `mac` multicast (low bit of the first octet) / all zeros / equal to a NIC's MAC | `ha.wan.mac: <m> is a multicast address; it must be a unicast MAC` / `ha.wan.mac: all zeros` / `ha.wan.mac: <m> is the MAC of one of this node's NICs; the shared MAC must be its own` |
| `sync_key_file` missing / not absolute / equal to `auth_pass_file` | `ha.sync_key_file: required with ha.wan.shared (...)` / `... must be an absolute path` / `... must be a different file than ha.auth_pass_file (...)` |
| `peer_lan` missing | `ha.peer_lan: required with ha.wan.shared (the peer's own LAN address, the second heartbeat path)` |
| `peer_lan` outside the LAN / equal to `lan.address` / equal to `ha.vip.lan` | `ha.peer_lan: <p> is outside the LAN <net>` / `... same as this node's lan.address (...)` / `... same as ha.vip.lan (...)` |
| `witness` outside the LAN / equal to this node, the peer or the VIP | `ha.witness: <w> is outside the LAN <net>` / `ha.witness: must be a third host, not this node, the peer or the VIP` |
| `takeback.mode` unknown | `ha.takeback.mode: must be one of delay, manual, window` |
| `takeback.delay` not an int (bool refused) or < 30; `max` < 1; `period` < 60 | `ha.takeback.<k>: integer, at least <lo>` (lo 30, 1, 60) |
| mode `window` without `window` | `ha.takeback.window: required with mode 'window' (HH:MM-HH:MM, local time, may wrap midnight)` |
| `window` not `^([01]\d\|2[0-3]):[0-5]\d-([01]\d\|2[0-3]):[0-5]\d$` / start == end | `ha.takeback.window: '<w>' is not HH:MM-HH:MM` / `... start and end are the same` |
| `window` with another mode | `ha.takeback.window: only with mode 'window'` |
| `sync_port` not an int in 1024-65535 (bool refused) / one of 22, 53, 67, 3780, 8000 | `ha.sync_port: integer 1024-65535` / `ha.sync_port: <p> is used by another service` |
| a declared `links:` entry of kind `vlan` whose `parent` is `wan.name` or the underlay name | `<path>.parent: '<p>' is the shared WAN's NIC; a link cannot sit on it with ha.wan.shared` |
| a `bond` or `bridge` member (`link:` or a bare name) that is `wan.name` or the underlay name, or whose `match` has the WAN's MAC (any spelling) or the WAN's `match.name` | `<path>.members[i]: is the shared WAN's NIC; a <bond\|bridge> cannot take it with ha.wan.shared` |

Also unchanged from HA today: a single LAN zone (`ha: several LAN zones with HA are not supported yet ...`). Without `ha.wan.shared`, HA
with `wan.address: dhcp` stays an error: `wan.address: HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true for one shared
DHCP address, SPEC 9.9)`. Warnings (printed by `dmzctl validate`, not errors): with `underlay_address`, `ha.wan.underlay_address <a> puts an
address on the physical WAN NIC <underlay>: that is a second identity (MAC and IP) towards the ISP, which breaks the one-MAC rule of a shared WAN
port; use it in a lab or for management only`. The preflight (NIC list) names the **underlay**, not `wan.name`, for the WAN NIC.

**`wan.dhcp_servers`** (any config with `wan.address: dhcp`, introduced as SR-024): a non-empty list of IPv4 addresses; errors
`wan.dhcp_servers: only with address 'dhcp'`, `wan.dhcp_servers: must be a non-empty list of addresses`, or the address parse error per entry
(`wan.dhcp_servers[i]`). Effects: the firewall's WAN DHCP-client rule is `iifname "<wan>" ip saddr { a, b } udp sport 67 udp dport 68 accept`
(comment `wan dhcp client (pinned servers)`) instead of `ip saddr != 127.0.0.0/8 ip saddr != @lan_nets udp sport 67 udp dport 68 accept`
(`wan dhcp client`); with a shared WAN, dhcpcd also gets one `whitelist <addr>` line per server (11.6). Without the key nothing changes.

**The sync key file** (`ha.sync_key_file`, root-owned, mode 0600, the same content on both nodes): the guard reads it, strips surrounding
whitespace and uses the bytes as the HMAC key; it must be at least **32 bytes** after stripping (else the guard exits 1 with
`<file> is missing or shorter than 32 bytes`). The apply checks, before any change (TestSyncKey_RAPPLY10): the file exists, its mode is exactly `0600` or `0400`
(owner read-only is fine for a secret; anything else, 0700 and 0640 included, is refused), owned by root (skipped under a test root), and holds >= 32 bytes; the failure text names
the file and the recipe `umask 077; head -c 48 /dev/urandom | base64 -w0 > <file>`. It is a separate secret from the VRRP password (max 8 chars). `dmzctl bootstrap` creates it on the primary
and `bootstrap --join` copies it to the secondary (Q-CLI-12, Q-CLI-13). In the link-local mode the same key also signs the heartbeat frames ([shared-wan-lease.md](shared-wan-lease.md) R-SW-36).

**Packages** added by shared mode (on top of HA's `keepalived`, `conntrack-tools`): `dhcpcd`, `iputils` (arping -U). Files owned by the plan (its owned globs) with shared mode:
`/etc/dmz/dhcpcd-wan.conf`, `/etc/systemd/system/dmz-ha-guard.service`, `/etc/dmz/ha-guard.json`; `/usr/lib/dmz/ha/*` and
`/etc/systemd/system/keepalived.service.d/dmz-*.conf` were already owned by HA.

## 11.2 What runs where

| Piece | Active node | Standby node |
|---|---|---|
| physical NIC (`underlay_name`) | up, no address (or `underlay_address`), IPv6 off, LLDP off, no DHCP | same |
| shared device `wan.name` (macvlan on the underlay, `mode private`, MAC `ha.wan.mac`) | present, up, DHCP client running | **absent** (deleted) |
| DHCP client (`dhcpcd`, one instance, on `wan.name` only) | running, `noarp`, `ipv4only`, `clientid` = the shared MAC, never releases | not running |
| LAN VIP, conntrackd, Kea hot standby | as today (this section changes nothing there) | as today |
| VRRP | unicast over the HA link only (as today) | |

**R-SW-2** (built; golden `gateway-ha-shared-wan*` `etc__dmz__nftables.nft`; TestStatusSharedNoGuardAndCounters_RCLI26; rig W.SW3.leak, W.SW3.no-signalling) **No VRRP, multicast or other HA
signalling shall ever be sent on the WAN.** The firewall's output path drops VRRP (proto 112), conntrackd (udp 3780), the guard channel (tcp `sync_port`) and multicast on `wan.name` and the
underlay, and counts it (a non-zero counter is a defect: `dmzctl ha status` marks it, 11.7, and the alert AL-HA-6 raises when `ha_leak` rises).

**R-SW-3** (built; goldens `gateway-ha-shared-wan*` network and sysctl files; rig W.SW1.standby-no-wan, W.SW3.nodes-silent) The standby shall send nothing on the
WAN (no address, no IPv6, no LLDP, no DHCP): networkd does not manage `wan.name` (`Unmanaged=yes`); the underlay's `.network` has `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, `LLDP=no`,
`EmitLLDP=no`, no DHCP. `disable_ipv6=1` on both.

**R-SW-4** (built; goldens `gateway-ha-shared-wan*` `etc__dmz__nftables.nft`) The firewall's WAN zone is `wan.name`. Rules shall match it by name
(`iifname`/`oifname`), so they load on a node where it does not exist. The flowtable never lists `wan.name` (it may not exist when the ruleset loads); the underlay is not a zone, and the
input/forward chains drop everything arriving on it except, with `underlay_address`, what `wan_to_local` allows.

## 11.3 Rendered files and the HA guard

**Rendered files** (exact content: the goldens; paths relative to `/`; "notify" = plan handlers; with `ha.wan.shared` only unless "all HA"):

| File | Mode | Notify | Content (see) |
|---|---|---|---|
| `etc/keepalived/keepalived.conf` | 0600 | `reload keepalived` (all HA: `restart keepalived`) | 11.3.1 |
| `etc/systemd/system/keepalived.service.d/dmz-ha.conf` | 0644 | `daemon-reload` only (all HA: plus `restart keepalived`) | 11.3.1 |
| `usr/lib/dmz/ha/notify.sh` | 0755 | none | all HA's notify with one more line: after the state file is written and logged, `[ -x wan.sh ] && wan.sh "$STATE"`, before the conntrackd `case` |
| `usr/lib/dmz/ha/wan.sh`, `dhcpcd-hook.sh`, `wan-check.sh` | 0755 | none | 11.6 |
| `etc/dmz/dhcpcd-wan.conf` | 0644 | `restart dhcpcd-wan` (R-SW-46: only the node that holds the shared WAN restarts dhcpcd; the standby reads it at its next pivot) | 11.6 |
| `etc/systemd/system/dmz-ha-guard.service` | 0644 | `daemon-reload`, `restart dmz-ha-guard` | below |
| `etc/dmz/ha-guard.json` | 0644 | `reload dmz-ha-guard` | the guard's settings as JSON, `sort_keys`, indent 2: `role peer ha_address peer_lan witness sync_port sync_key_file takeback{mode delay window max period} wan lan dhcp`; its only job is to change when a guard-relevant setting changes, so the apply reloads the guard (R-SW-22) |
| `etc/systemd/network/10-dmz-wan.link` / `.network` / `10-dmz-wan-shared.network` | 0644 | `reload networkd` | 11.3.2 |
| `etc/dmz/nftables.nft` | | | 11.3.3 |
| `etc/sysctl.d/90-dmz.conf` | | `reload sysctl` | 11.3.4 |

In schema 2 with a 6in4 tunnel on the shared WAN, `dhcpcd-hook.sh` also runs `dmzctl ipv6 tunnel update --if-changed` in the background when the address changed (TestSharedWANTunnel,
TestSharedWANWithoutATunnelHasNoBrokerUpdateInTheHook); without a tunnel the hook is unchanged byte for byte.

Services (plan): `dmz-ha-guard.service` (component `ha`, enabled, started), besides keepalived and conntrackd as today. Handler texts shown by
`dmzctl plan`: `reload keepalived` = "systemctl reload keepalived (SIGHUP: keeps the VRRP state and runs no notify script; restart when it is
not running)"; `restart dmz-ha-guard` = "systemctl restart dmz-ha-guard (a restart starts held: the node leaves the active role until the guard
releases)"; `reload dmz-ha-guard` = "systemctl reload dmz-ha-guard (SIGHUP: the guard reads its settings again and keeps its state; no pivot)". Handler implementations: reload = `systemctl is-active --quiet keepalived && systemctl reload keepalived || systemctl
restart keepalived`; guard restart = `systemctl restart dmz-ha-guard.service`; guard reload = `systemctl is-active --quiet dmz-ha-guard.service && systemctl reload dmz-ha-guard.service || true`. Render order: `sharedwan` follows `keepalived` in the renderer list.

**The guard unit** (`dmz-ha-guard.service`, exact):
```
[Unit]
Description=dmz HA guard (hold file, sync channel, takeback) for the shared WAN port
Before=keepalived.service
After=network.target systemd-networkd.service

[Service]
Type=notify
ExecStartPre=/usr/bin/mkdir -p /run/dmz
ExecStart=/usr/bin/dmz-ha-guard
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
ProtectHome=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
```
(preceded by a `# dmzd (SPEC 9.9.3) ...` comment). `Type=notify`: the guard sends `READY=1` to `$NOTIFY_SOCKET` once the hold
file says 1 (or 0 when resuming) and the control socket is bound; the sync server may still be starting (it is retried every tick until the HA
address exists). A control socket that cannot be bound stops the guard with exit 1. SIGTERM: sets the stopping flag (below), saves the flap state and exits 0. **SIGHUP** (`systemctl reload`, R-SW-22): the guard reloads `gateway.yml` and the sync key
and applies them without any change of state (phase, hold, `ready_since`, flap state, `tb_failed` stay): the machine takes the new `role`, `witness` (set or not), `takeback.mode/delay/window/max/period`
at once (a changed window or mode forgets the window instance already tried; a changed role counts from the next decision); a changed HA address, `sync_port` or key closes the sync listener and
the run loop binds a new one; the peer URL, the DHCP flag and the lease path follow; in the link-local mode the heartbeat paths follow the configured interfaces (R-SW-36). A config that does not load, no longer has `ha.wan.shared`, or a key shorter than 32 bytes is refused with a log
line and the running settings stay. Log: `dmz-ha-guard: reloaded: <k old -> new; ...|nothing changed>`. The signal handler is installed before READY, so a reload never kills a starting guard.

`dmz-ha-guard.service` (only with `wan.shared`) runs on both nodes. It owns the decisions keepalived cannot make:

- **The hold file** `/run/dmz/ha.hold` is a keepalived `track_file` with `weight 0` and `init_file 1`: while it holds a non-zero value the
  instance is in FAULT (no VIPs, no WAN). The guard writes `1\n` or `0\n` (two bytes, in place, no truncate, so keepalived's inotify never sees an empty file), at start (before keepalived),
  whenever the decision changes and whenever a tick finds the file different (repairs a keepalived restart that reset it).
- **The sync channel** ([ha-guard](../contracts/ha-guard.md) 3.1): a small HTTP service bound to this node's HA-link address (`ha.interface.address` IP), `sync_port`. The
  firewall allows `tcp dport <sync_port>` only from `ha.peer` on the HA link (`iifname "<ha>" ip saddr <peer> tcp dport <port> accept`, comment
  `HA peer: guard sync channel`).
- **Lease copy**: the active node's guard pushes nothing; the standby pulls `/lease` every 10 s while the peer is active and after each change of
  the peer's VRRP state, and keeps it as dhcpcd's lease file for `wan.name`. The new active node's dhcpcd therefore starts with the current lease
  and sends an INIT-REBOOT REQUEST (one round trip) instead of DISCOVER; `lastlease` keeps the address if the ISP is slow to answer.
- Keepalived `nopreempt` and `state BACKUP` on both nodes with `wan.shared`: who becomes active is decided by the guard (startup,
  11.4) and by takeback (11.5), never by a VRRP priority race. Priorities stay 150/100 so a simultaneous start still elects the
  primary.

**R-SW-41** (built; TestParseLeaseEnv_RSW41, TestCheckLeaseBlob_RSW41, TestGuard_RSW41_AHostileLeaseWritesNothing, TestGuard_RSW41_TheEnvIsWrittenFromTheTypedRecord; golden `gateway-ha-shared-wan` `wan.sh`; report-04; rig: a pivot with a copied lease) **The peer's lease is data, never code.** The standby's guard shall parse the `env` of the peer's `/lease` answer into a typed record (`LEASE_IP` an IPv4 address, `LEASE_PREFIX` 0 to 32 (default 24), `LEASE_ROUTER` and `LEASE_SERVER` an IPv4 address or empty, `LEASE_TIME` and `LEASE_OBTAINED` non-negative integers) and write the file from that record, in a fixed order, never the peer's bytes. An unknown key, a duplicate, a line that is not `KEY=value` or a value of another shape shall refuse the whole lease (nothing is written, the guard logs `sync: lease env from the peer refused: <why>`). The dhcpcd lease file shall be at most 16 KiB and a DHCP message (at least 240 bytes, magic cookie `63 82 53 63`), else the lease is refused the same way. `wan.sh` shall read the file with `sed` one key at a time and check each value's shape again before use; it never sources the file.

**R-SW-42** (built; TestChannel_RSW42_Vectors, TestChannel_RSW42_TwoIdenticalCallsInOneSecond, TestChannel_RSW42_ReflectedAndSelfClaimedRequestsAreRefused, TestChannel_RSW18_Refusals, TestSyncChannel_RSW18_LoopbackRoundTrip; report-05; [ha-guard](../contracts/ha-guard.md) 3.1) **The sync MAC names the sender, the receiver and the request.** The signature of the sync channel shall cover the sender's role, the receiver's role and a fresh 128-bit nonce, and the answer's signature the request's nonce and the responder's role (`X-Dmz-Sync: 2`). A node shall refuse a request whose sender is itself, whose receiver is not itself or whose sender is not its peer's role (`wrong sender or receiver`), and shall refuse an answer that is not from its peer; the replay memory is keyed by the nonce, so two calls in one second are both served. There is no version-1 fallback: the two nodes of a pair are upgraded together until the version window of Q-HA-19 is built (A-3). The planned lease messages of F-2 use the same scheme.

**R-SW-5** (built; TestStartup_RSW5_EveryStartIsHeld, TestGuard_RSW5_HoldFileIsWrittenInPlaceAndRepaired; golden `keepalived.conf` `init_file 1`) Every start shall begin held: boot and
keepalived start always begin with the hold file at 1 (`init_file 1`, and the guard writes `1` before keepalived starts), except the guard restart on the active node of 11.4 (R-SW-14).

### 11.3.1 keepalived

Differences from the static-VIP `keepalived.conf` (the golden shows the whole file; [ha.md](ha.md) R-HA-4):
- `state BACKUP` on both nodes (also on a primary with `preempt: true`), `nopreempt` always, priority 150 (primary) / 100 (secondary), `advert_int 1`.
- `track_file dmz_maint { file "/run/dmz/ha.maint"; weight 0; init_file 0 }` (not -80: under `nopreempt` a lower priority cannot move the
  active role, so maintenance must mean FAULT; this is what makes `dmzctl ha failover` work).
- `track_file dmz_hold { file "/run/dmz/ha.hold"; weight 0; init_file 1 }` and `dmz_hold` in the instance's `track_file`.
- `vrrp_script dmz_wan_check { script "/usr/lib/dmz/ha/wan-check.sh"; interval 2; timeout 3; fall 3; rise 2; weight -60 }` as `track_script`
  (informational under `nopreempt`: a node whose gateway does not answer is not demoted, the other node would have the same upstream).
- `track_interface { <lan.name> <underlay> }` (the shared device is absent on the standby; a lost cable is the underlay's carrier).
- no `virtual_ipaddress` for the WAN (`vip.wan` is forbidden); the LAN VIP only.
- the drop-in `dmz-ha.conf`: `[Unit] Wants=conntrackd.service dmz-ha-guard.service`, `After=conntrackd.service dmz-ha-guard.service
  network-online.target`, `[Service] ExecStartPre=/usr/bin/mkdir -p /run/dmz`, `ExecStopPost=-/usr/lib/dmz/ha/wan.sh STOP` (a killed
  keepalived must not leave the macvlan and dhcpcd beside the new active node).
- apply: a changed `keepalived.conf` is applied with `reload keepalived` (R-SW-14), a changed drop-in with `daemon-reload` only (effective at
  the next restart).

### 11.3.2 Network files

- `10-dmz-wan.link`: matches the physical NIC by `MACAddress=<wan.match.mac>` and sets `Name=<underlay>` (the usual `.link` of a WAN, with the
  underlay name). `wan.match` by name instead of MAC follows the existing link-file rules.
- `10-dmz-wan.network` (underlay): `[Match] Name=<underlay>`, `[Network]` with `Address=<underlay_address>` when set, then `LinkLocalAddressing=no`,
  `IPv6AcceptRA=no`, `LLDP=no`, `EmitLLDP=no`, `ConfigureWithoutCarrier=yes`; with `underlay_gateway`: `[Route] Gateway=<g>` `Metric=1000`, then one
  `[Route] Destination=<r>` `Gateway=<g>` per `underlay_routes` entry (no metric: more specific than the shared default route, whoever holds the
  WAN); finally `[Link] RequiredForOnline=no`.
- `10-dmz-wan-shared.network`: `[Match] Name=<wan.name>` `[Link] Unmanaged=yes`.
- the NIC tuning unit (`dmz-nic-tune.service`) runs ethtool on the underlay instead of `wan.name`.
- `10-dmz-ha.network` ends with `RequiredForOnline=degraded` (every other pair: `no`), and
  `/etc/systemd/system/systemd-networkd-wait-online.service.d/dmz-online.conf` (0644, component `network`, notify `daemon-reload` only: it takes effect at
  the next boot) replaces the unit's `ExecStart` with `/usr/lib/systemd/systemd-networkd-wait-online --timeout=10`. Every plan owns the drop-in (quietly, not in
  `plan.json`), so a document that stops sharing its WAN removes it.

**R-SW-45** (built; TestOnline_RSW45_EveryPlanHasALinkThatCountsForOnline; goldens `gateway-ha-shared-wan*` `10-dmz-ha.network` and the drop-in; Q-NET-6, report-57; rig: Z on
rig-sa, Z.B1.ready-after-guard and Z.B2.master-after-guard, open) **A shared-WAN pair shall reach network-online at boot.** `systemd-networkd-wait-online` succeeds only when at
least one managed link counts, and the shared device is unmanaged and the underlay does not count (R-SW-3): the HA link counts (`degraded`: its link-local address is enough), and
the wait is capped at 10 s so a dead HA link at boot does not hold Kea, keepalived and the resolvers (all `After=network-online.target`) for the default 120 s. A VIP pair and a
single box count their WAN (`routable`) and get no drop-in.

**R-SW-46** (built; TestSharedWan_RSW46_DhcpcdConfNotifiesItsRestart, TestDhcpcdWan_RSW46_RestartOnlyWhereTheSharedWanIs, TestDhcpcdWan_RSW46_RollbackRestartsWithoutAnInput,
TestDhcpcdWan_RSW46_PlanWarnsBeforeTheApply, TestApply_RSW46_WarnsAndAsksBeforeTheWanInterruption, TestOSRunner_RSW46_ADaemonHoldingThePipesDoesNotHoldTheApply; goldens `gateway-ha-shared-wan*` `plan.json`; Q-HA-35, rig run 900; rig W
SW13 (run 956 on 2.0.22: the standby passed, the holder restarted dhcpcd and had its lease again in a second, but the apply never returned, because the backgrounded dhcpcd held the runner's output pipes; the runner now reads output for at most 3 s after a command exits, 2.0.24): the pin changes on both nodes, the holder restarts dhcpcd and has its lease again without a pivot, the standby runs nothing) **A changed pin acts at once on the node that holds the shared WAN, and
the admin is warned first.** `/etc/dmz/dhcpcd-wan.conf` (its `whitelist` lines are `wan.dhcp_servers`) notifies `restart dhcpcd-wan`. The handler acts only where the shared WAN
device exists (the pivot creates it on the active node and deletes it on the standby): `dhcpcd -f /etc/dmz/dhcpcd-wan.conf -x <wan>` (no release, as a standby pivot), then
`dhcpcd -f /etc/dmz/dhcpcd-wan.conf -b <wan>` (INIT-REBOOT with the saved lease); a failed start fails the apply. The standby runs nothing and reads the file at its next pivot. The
handler takes the device from the input, else from the file's `allowinterfaces` line, so a rollback, which runs a restored file's handlers with no input, puts the old list into force
at once too. The plan (R-APPLY-50) records whether this node holds the shared WAN (fact `shared_wan_held`, covered by the hash: a pivot between plan and apply makes the plan stale)
and, when it does, carries `warning`: the WAN and every flow through it are interrupted for a few seconds, and if no listed server answers the node gets no lease and the site has no
internet until the list is fixed or the pair fails over. `dmzctl apply` through the daemon plans first and prints the warning **before anything changes** (owner: "we should strongly
warn about the consequences and the interruption before applying"); at a terminal it applies only after `yes`, sending the plan's hash; `--confirm-now` and a run without a terminal
print it and go on. The handler is impact class `flows` (R-APPLY-57). The interruption does not move the role: the holder's guard does not yield for a link while the apply lock is held nor for 13 s after (Q-HA-46, R-HA-41). In practice only a pin changes the file: the rest is fixed text and `allowinterfaces` (the WAN's name).

### 11.3.3 Firewall additions

- named counters `ha_leak` and `wan_mcast` in table `inet dmz` (declared before the chains, empty bodies).
- input chain: with `underlay_address`: the `wan_to_local` services for `iifname "<underlay>"` (comment `underlay icmp`, `underlay ssh`, ...); then
  `iifname "<underlay>" jump drop_log` (`the shared WAN's underlay is not a zone`) always.
- output chain (policy accept), first four rules, `<leave>` = `{ "<wan.name>", "<underlay>" }`:
  `oifname <leave> ip protocol vrrp counter name ha_leak drop`, `... udp dport 3780 counter name ha_leak drop`, `... tcp dport <sync_port> counter name
  ha_leak drop`, `... ip daddr 224.0.0.0/4 counter name wan_mcast drop` (comments `R-SW-2: ...`, `the ISP side hears no multicast from the box
  (LLMNR, mDNS, IGMP)`). Locally generated multicast is dropped including IGMP; forwarded traffic is not affected.
- flowtable devices: the LAN names only (never `wan.name`), when `performance.flowtable` is on.
- the WAN DHCP-client rule is the pinned one when `wan.dhcp_servers` is set.
- the hold ruleset (`/etc/dmz/nftables.hold`) counts the underlay as a WAN-side interface (with `hold_ssh: lan`, ssh is not accepted on it).
- link-local mode (schema 2): the input rules of [shared-wan-lease.md](shared-wan-lease.md) R-SW-36 (ND, heartbeat) and R-SW-39 (overlay).

### 11.3.4 sysctl (`/etc/sysctl.d/90-dmz.conf`)

All HA configs (not only shared): `net.ipv4.ip_nonlocal_bind = 0`, `net.ipv6.ip_nonlocal_bind = 0`,
`-net.netfilter.nf_conntrack_tcp_be_liberal = 1` and **`-net.netfilter.nf_conntrack_tcp_loose = 1`** (with the two comment lines
explaining why; [ha.md](ha.md) R-HA-14). Non-HA configs keep `-net.netfilter.nf_conntrack_tcp_loose = 0`. Reason: a node that ran a single-node config keeps tcp_loose 0 until
reboot; conntrackd's start-up flush then turned every flow INVALID (rig run 99, the runner lost CI for 2 h). A leading `-` means "ignore a
failure to set" (the sysctl.d syntax).

Shared mode adds, after the HA block (the `-` prefix as above):
```
# shared WAN port (ha.wan.shared): no IPv6 on the underlay or on the shared device
-net.ipv6.conf.<underlay>.disable_ipv6 = 1
-net.ipv6.conf.<wan.name>.disable_ipv6 = 1
-net.ipv4.conf.<underlay>.arp_ignore = 1       -net.ipv4.conf.<underlay>.arp_announce = 2       -net.ipv4.conf.<underlay>.arp_filter = 1
-net.ipv4.conf.<wan.name>.arp_ignore = 1       -net.ipv4.conf.<wan.name>.arp_announce = 2       -net.ipv4.conf.<wan.name>.arp_filter = 1
```
(one assignment per line in the file; the golden has the exact order and comments). `wan.sh` sets the same values at run time (11.6) because
the shared device does not exist at boot. A schema 2 `sysctl` section changes this file only as its own spec says (Q-CFG-4); a schema 1 document renders the earlier bytes.

## 11.4 Startup and recovery

**Observations**, taken once per tick (every 1 s, in parallel; a tick that takes longer than 1 s starts the next at once, at least 50 ms later):
`peer` = the peer's `GET /state` answer (timeout 1.5 s; none on any error, bad signature or non-200); `ha_ping` = `ping -c 1 -W 1 <ha.peer>`
succeeded (subprocess timeout 3 s); `lan_ping` = `ping -c 1 -W 1 -I <lan.name> <peer_lan>`; `witness_ping` = the same for `witness`
(none when none is configured); `vrrp` = the content of `/run/dmz/ha.state` upper-cased (written by notify.sh: MASTER, BACKUP, FAULT, STOP; none
when absent); `kea` (only while in phase `sync` and the config has a DHCP LAN): Kea's HA state of this server read with `{"command":"status-get"}`
on the unix socket `/run/kea/kea4-ctrl-socket` (1 s timeout; value of `arguments."high-availability"[0]."ha-servers".local.state`, unreadable when it
cannot be read), otherwise `"n/a"`. In the link-local mode (schema 2) also `ll` = the verdict of every link-local heartbeat path (R-SW-36); in the v4 mode there is none.

**Evidence class** of the peer, the best of: `active` (`peer.vrrp == "MASTER"`), `up` (`peer` answered or `ha_ping`: **peer liveness on the HA link is
the guard's answer or, failing that, an ICMP echo**: a peer whose guard is dead but whose kernel answers still counts as up, so a hard-killed
active node does not freeze the survivor in `link_down`, SW5), `link_down` (not up, and `lan_ping` or, in the link-local mode, any link-local path up: the HA link is broken, the peer is alive
on another path), `dead` (nothing). Rank dead < link_down < up < active. A live link-local path alone is never `up`: VRRP travels on the v4 HA link, so a node that hears the peer only over
link-local is held (Q-HA-9).

On guard start (boot, or service restart) the hold is `1`, with one exception: a guard that starts while `/run/dmz/ha.state` says MASTER and
`/sys/class/net/<wan.name>` exists (/run is tmpfs, so a boot never matches) **resumes as the holder**: phase `ready`, hold `0`, reason `resumed as the
holder (guard restart on the active node)`, no listen phase, so an apply that restarts the guard does not move the WAN to the peer. Otherwise:

1. **Listen** (3.0 s from the start, about three advert intervals; phase `listen`, reason `starting: listening for the peer`): the best class seen
   during the 3 s is kept (the observation of the deciding tick included).
2. **Decide** on that class (also re-used by the held phases below):

| Class | Primary | Secondary |
|---|---|---|
| `active` | phase `sync`, hold stays 1, start the sync tasks (step 3) | same |
| `up` (both starting) | release at once: phase `ready`, hold 0, reason `the peer is up and not active: the primary releases at once` | phase `wait_primary`, hold 1, reason `waiting for the primary to become active` |
| `link_down` | phase `link_down`, hold 1, reason `ha link down, peer alive on lan` | same |
| `dead`, no witness configured or the witness answers | release: `the peer is silent on both paths: cold start or a dead peer` | same |
| `dead`, witness configured and silent | phase `wait_witness`, hold 1, wait **30 s** | same, wait **40 s** |

3. **Held phases** (evaluated every tick):
   - `wait_primary`: peer active -> decide(active); `ha_up` false -> decide(current class); 10 s in the phase -> release (`the primary did not become
     active within 10 s`).
   - `link_down`: every 2 s (`REEVAL`) re-evaluate: class != link_down -> decide(class), else restart the 2 s timer. **Do not contest** meanwhile.
   - `wait_witness`: class != dead -> decide(class); witness answers -> release (`the witness answers: the peer is dead`); the 30/40 s expire ->
     release (`the witness stayed silent: a lone survivor does not stay dark`). A lone survivor never stays dark (R-SW-7).
   - `sync` (the peer is active; reason `syncing`): the tasks started at entry are (a) `conntrackd -C /etc/conntrackd/conntrackd.conf -n` (timeout
     10 s; skipped when `conntrackd` is not in `PATH`), (b) `pull_lease` (11.3), tried up to 5 times, 1 s apart; both are marked done when the
     task ends **whether or not they worked** (a failure is only logged: `sync: conntrackd -n failed (continuing)`, `sync: no lease from the
     peer (continuing)`: the gate is a wait, not a requirement); (c) Kea's HA state must be neither unreadable nor `waiting` nor `syncing`
     (`n/a` when no DHCP). `syncing` in the status is the comma list of the pending items from `conntrack, lease, kea`. All done -> release (`sync
     complete`); 60 s in the phase -> release anyway (`sync bound (60 s) reached, still waiting for <items>`). Class `dead` -> release at once
     (`the peer died during the sync: active without a complete sync beats no internet (R-SW-8)`); `link_down` -> phase `link_down`; `up` (the peer
     is no longer active) -> release (`the peer is no longer active: nothing to sync`).
4. **Ready** (phase `ready`, hold 0): keepalived goes BACKUP (or MASTER when the peer is silent and nothing else is active: with `nopreempt` and no
   advert it elects itself) and the node is a full standby.

**R-SW-6** (built; TestStartup_ListenKeepsTheBestEvidenceSeen, TestStartup_PeerActiveSyncsThenReleases, TestStartup_SyncWaitsForKea, TestStartup_SyncIsBounded,
TestStartup_BothStartingPrimaryReleasesAtOnce, TestStartup_BothStartingSecondaryWaitsForThePrimary, TestStartup_LinkDownStaysHeld, TestStartup_LinkDownLooksAgainEvery2s, TestGuard_SyncTasksOpenTheGate,
rig W.SW1.state, W.SW6.syncing, W.SW7.primary-active) The guard shall decide startup and the held phases by the table and the rules above.

**R-SW-7** (built; TestStartup_RSW7_PeerSilentNoWitnessReleases, TestStartup_RSW7_WitnessSilentWaits30And40, TestStartup_WitnessWaitEnds) A lone survivor shall become active even
when the witness is silent: after the 3 s listen plus 30 s (primary) or 40 s (secondary), i.e. 33/43 s from the guard start; without a witness, after the listen. (The single-ip lease adds
its own condition, R-SW-26, once built.)

**R-SW-8** (built; TestSync_RSW8_ADeadPeerOverridesTheGate; rig W.SW8.syncing, W.SW8.active) **A dead peer shall override the sync gate** (the `sync` rule above).

**R-SW-9** (built; TestRuntime_RSW9_AStandbyNeverBecomesActiveBesideALivePeer, TestRuntime_TheHolderKeepsTheWAN, TestRuntime_QHA9_RSW24_AStandbyNeverBecomesActiveBesideALiveLLPath;
rig W.SW11.no-takeover, L4) **Runtime guard:** a non-holder shall never become active beside a live peer. In phase `ready`, a node whose `vrrp != MASTER` that sees `ha_up` false and `lan_ping`
true (or, in the link-local mode, any link-local path up) goes to phase `link_down` with hold 1. The holder keeps the WAN. A node whose LAN or underlay carrier is down goes FAULT through
keepalived's `track_interface` (as today).

**`ready`** (reported to the peer and in the status): phase is `ready` or `takeback`, hold is 0 and `vrrp` is BACKUP or MASTER. `ready_since` is the
time it became so; it resets to the current time when the node loses MASTER (BACKUP/FAULT after MASTER) and to none whenever the node is not ready.

## 11.5 Takeback to the primary

With a shared WAN every move is break-before-make, so moving back is a policy the operator chooses (`ha.takeback.mode`):

| mode | when the primary takes the WAN back | suits |
|---|---|---|
| `delay` (default, 300 s) | after it has been *ready* without interruption for the effective delay | asymmetric hardware (the primary is the better box) |
| `manual` | only on `dmzctl ha takeback` on either node | symmetric hardware: stay where you are |
| `window` | at the first moment inside `window` while ready for >= 5 s, once per window instance | symmetric hardware, move back at a quiet hour |

**Conditions to start an automatic takeback** (evaluated every tick in phase `ready`): this node is the *primary*, `vrrp == BACKUP`, the peer is
`active`, `ready_since` is set, `tb_blocked` is empty. The secondary never takes back. Window mode: `in_window(window, localtime)` returns (inside, key);
`key` is the ordinal day the window instance started on (a window that wraps past midnight started yesterday after 00:00); a takeback is tried
when inside, `key != window_done`, and ready for 5 s (`MIN_READY`); `window_done := key` then (once per instance, also when it failed). The window
is half-open: start inclusive, end exclusive; `start < end` -> same day, else wraps.

**Counting and the flap limit.** An automatic takeback first drops `tb_times` entries older than `period`; if `len >= max`, it sets `tb_blocked`
to `automatic takeback stopped: <max> takebacks within <period> s (`dmzctl ha takeback` still works, `dmzctl ha takeback --reset` clears this)` (latched
until `--reset`; logged once) and does nothing; else it appends the time and starts the handover. `dmzctl ha takeback` (manual) is not counted and
always works (when its preconditions hold). **Backoff**: the effective delay is `min(delay * 2^failed, 86400)`.
A takeback **fails** when (a) the primary is not MASTER 30 s (`TAKEBACK_BOUND`) after phase `takeback` started (the guard log `takeback failed: not
active 30 s after the release; next delay <n> s`, `failed += 1`, phase back to `ready`, reason `takeback failed`), or (b) after the primary became
MASTER by takeback (`tb_master_since`), keepalived reports BACKUP or FAULT **after MASTER, while the guard keeps running** and `stopping` is false
(`takeback failed: the WAN was lost again; next delay <n> s`, `failed += 1`). **A stop is not a failed takeback** (R-SW-21). A takeback that stays
MASTER for the effective delay resets `failed` to 0.

**The coordinated handover** (the primary's guard, phase `takeback`, hold 0, reason `taking the WAN back: asking the peer to release it`): a background task
does (1) `pull_lease` (the final lease), (2) `POST /release` (empty JSON body `{}`, timeout 3 s) to the peer, logging `takeback: final lease
copied|NOT copied; release accepted|refused: <why>`. The secondary's `/release` handler answers `{"ok":true,"why":"released"}` and enters phase `yield`
(hold 1, reason `released to the peer (takeback)`) only when its own `vrrp == MASTER`; otherwise `{"ok":false,"why":"not active"}` (still HTTP 200).
The held secondary is FAULT: keepalived sends a priority-0 advert, removes the LAN VIP, notify runs `wan.sh FAULT` (deletes `wan.name`); the
primary, ready and BACKUP, becomes MASTER on the priority-0 advert; phase `takeback` -> `ready` (reason `took the WAN back`) on `vrrp == MASTER`.
**Yield bound**: a node in phase `yield` clears its hold (phase `ready`) as soon as the peer reports active, or the peer is silent on both paths
(it died after taking the WAN), or **10 s** (`YIELD_BOUND`) after entering `yield` at the latest, so a failed handover never leaves nobody
holding the WAN. It stays BACKUP (`nopreempt`) afterwards and its `ready_since` restarts.

**`dmzctl ha takeback`** (control socket `{"cmd":"takeback"}`, [ha-guard](../contracts/ha-guard.md) 3.2), answers by case (`ok`, message):
- phase not `ready`/`takeback`: false, `not ready: <reason>`.
- on the primary: already MASTER: true, `this node already holds the WAN`; peer not active: false, `the peer does not hold the WAN: nothing to take
  back`; else sets `manual_req` -> true, `takeback requested: the peer is asked to release the WAN`. The request is executed at the next tick
  where this node is the primary, BACKUP and ready, and the peer is active (`tb_blocked`, `manual` mode and the delay do not matter; it is dropped once the node is MASTER).
- on the secondary: not MASTER: true, `the primary already holds the WAN`; MASTER but the peer's last `/state` says not `ready`: false, `the primary is not
  ready (it must be a synced standby first)`; else enters phase `yield` (reason `released to the primary (takeback)`) -> true, `this node released the WAN: the primary takes it over`.
- `--reset` (`{"cmd":"takeback","reset":true}`): clears `tb_times`, `tb_blocked`, `failed`, `window_done`, saves (removes the file), true, `takeback counter
  reset: automatic takeback is armed again`.

**R-SW-10** (built; TestTakebackDelay_RSW10_NotBeforeTheDelayThenOnce, TestTakebackLimit_RSW10_StopsAutomaticTakebackUntilReset, TestGuard_RSW10_CoordinatedHandover,
TestTakebackDelay_ADoesNotCompleteDoublesTheDelay, TestTakebackDelay_LosingTheWANAgainDoublesAndAStableOneResets, TestEffectiveDelayIsCapped, TestTakebackManual_TheCommandOnThePrimary,
TestTakebackManual_TheSecondaryCases, TestTakebackWindow_MovesAtTheFirstMomentInsideOnly, TestTakebackWindow_WrappingMidnight, TestYield_HoldClears, TestTakeback_RCLI26; rig W.SW6.takeback,
W.SW9.stops, W.SW9.reset, W.SW10.manual-takeover, W.SW10.window-open) Takeback shall work by `delay`, `manual` or `window`, with the flap limit and backoff, as above.

**R-SW-21** (built; TestStop_RSW21_IsNotAFailedTakeback) A stop shall not be a failed takeback: vrrp `STOP` (keepalived stopped by a shutdown or an apply) and a guard that received SIGTERM
(`stopping`) never count (R-SW-15 saves the state on the way out).

## 11.6 The WAN pivot (notify MASTER / BACKUP|FAULT|STOP)

The scripts are the goldens' (`usr__lib__dmz__ha__wan.sh`, `dhcpcd-hook.sh`, `wan-check.sh`, `etc__dmz__dhcpcd-wan.conf`); this section says what they do.

Every call of `wan.sh` first creates `/run/dmz` and `/var/lib/dmz`, sets the ARP sysctls of the underlay (`quiet_arp`, every state, R-SW-16), then (except
for the internal `_burst`) takes `flock` on `/run/dmz/wan.lock` (calls serialise; safe to run again in any state). Unknown argument: usage on stderr, exit 2. Always exit 0
otherwise.

`/usr/lib/dmz/ha/wan.sh MASTER` (`up`), with `t0` = the time of the call (`date +%s.%N`):
1. Stop a burst of a previous pivot (`/run/dmz/ha.burst.pid`: `pkill -P`, `kill`, remove); write `0` to `ha.garp`; remove `ha.ack`.
2. `ip link add link <underlay> name <wan.name> address <mac> type macvlan mode private` unless it exists (failure: log `cannot create ... on ...`, exit
   status 1 for the function, no further step); `net.ipv6.conf.<wan>.disable_ipv6=1`; `quiet_arp <underlay> <wan>` **before the device is up**;
   `resolvectl llmnr <wan> no`, `resolvectl mdns <wan> no` (errors ignored; the device is unmanaged by networkd, so resolved's global LLMNR/mDNS
   would otherwise use it); `ip link set <underlay> up`; `ip link set dev <wan> address <mac>`; `ip link set <wan> up`.
3. If `/var/lib/dmz/wan-lease.env` is readable ([ha-guard](../contracts/ha-guard.md) 3.5): `left = LEASE_OBTAINED + LEASE_TIME - now`. If `LEASE_IP` is set and `left > 10`: `ip addr
   replace <LEASE_IP>/<LEASE_PREFIX or 24> dev <wan> valid_lft <left> preferred_lft <left>`, and when `LEASE_ROUTER` is set `ip route replace default
   via <router> dev <wan> metric 10`, and when `LEASE_ROUTER_MAC` is a valid unicast MAC `ip neigh replace <router> lladdr <mac> dev <wan> nud reachable` (R-SW-47); `leasekind=copied`; else `expired`. No file: `none`.
4. Start the burst, the gateway pings and the gateway verify, detached (`setsid wan.sh _burst <t0> <leasekind>`, `setsid wan.sh _probe <t0>` and `setsid wan.sh _verify`, fd 9 closed so the lock is not inherited; R-SW-11, R-SW-47), then start dhcpcd: `/usr/bin/dhcpcd -b -f /etc/dmz/dhcpcd-wan.conf <wan>` (`-b`: do not wait; INIT-REBOOT with the copied lease file, else DISCOVER); failure only logs
   `dhcpcd did not start on <wan>`. Write the pivot record (`dir=active`, final 0). With `underlay_address`: `announce_underlay` (below).
5. **Gratuitous ARP burst** (R-SW-11): for `at` in `0 0.2 0.5 1 2 30` seconds after `t0`: sleep until `t0 + at` (not negative), wait up to 120 s (240 x 0.5 s) for
   an IPv4 global address on `<wan>` (none after 120 s: log `no WAN address after 120 s: no gratuitous ARP at +<at>s`, skip that one), `arping -U -c 1 -I <wan>
   <address>` (failure only logged), increment `ha.garp`, rewrite the pivot record. After the last: rewrite the pivot record with final 1 (journal line,
   [ha-guard](../contracts/ha-guard.md) 3.7), remove the pid file. Exactly 6 per pivot when an address exists. The MAC does not change, so the ISP gateway's ARP entry is already right; the
   burst moves the MAC in any switch between the modem and the two nodes.
6. The conntrack entries of an old address are flushed **by the dhcpcd hook**, not by `wan.sh`, and only when the lease brought a different address
   (11.6.1), because NAT'd flows to the old address cannot survive.

`wan.sh BACKUP|FAULT|STOP` (`down`): stop a burst; remember whether `<wan>` existed (`had`); `dhcpcd -x <wan>` (exit **without release**: the ISP keeps the lease
for the next holder); `ip link del <wan>`; remove `ha.ack`; `announce_underlay` when configured; when `had`, write the pivot record `dir=standby notify=<t0>
ack=- ms=<ms from t0 to now> addr=- gw=- lease=- garp=0` and log it (`pivot <line>`).

`announce_underlay` (only with `underlay_address`, in every state, in the background `( arping -U -c 2 -I <underlay> <ip> & )`, after the shared device was
created or removed; not counted in `ha.garp`): a neighbour that learned the underlay address with the shared MAC (ARP flux) is corrected. Without an
underlay address nothing is sent.

**R-SW-11** (built; goldens `gateway-ha-shared-wan*` `usr__lib__dmz__ha__wan.sh`; TestWanSh_RSW47_LearningTrafficBeforeDhcpcd; rig W.SW6.garp, W.SW7.garp, W.SW11.garp-isp; Q-HA-40) Exactly 6 gratuitous ARPs shall be sent per pivot to active
(at 0, 0.2, 0.5, 1, 2 and 30 s after the notify, each once an address exists). Four of them fall in the first 1.5 s so that a Proxmox bridge and a Cisco switch on the way learn the MAC from the first that gets through (owner, 2026-12-03; it was four at 0, 1, 2 and 30 s).

**R-SW-47** (built, gap; TestWanSh_RSW47_LearningTrafficBeforeDhcpcd, TestArpMAC_RSW47, TestLeaseEnv_RSW47_RouterMAC, TestGuard_RSW47_TheRouterMACTravelsWithTheLease; goldens `gateway-ha-shared-wan*` `usr__lib__dmz__ha__wan.sh`; owner, 2026-12-03: "We may need more aggressive arps on address migration. We have proxmox + cisco to get through. proxmox bridge needs to learn and propagate and the switch does too. Maybe we need to have a better ping process for attempting a few pings on failover rapidly." and "It's also possible that we need to program the arp table during failover - we have the arp from the running machine, and if we're waiting to learn the router addresses, we're missing a clear golden timing opportunity."; Q-HA-40) **Learning traffic and a seeded neighbour entry on a pivot to active.** (a) The active node's guard adds `LEASE_ROUTER_MAC` to the lease env it serves: the hardware address of the lease router from a complete entry (flags 0x2) of its neighbour table on the WAN device (`/proc/net/arp`), lower case with colons, never a multicast or zero address; nothing when there is no such entry. The standby's guard accepts the key as an optional part of the typed record (R-SW-41: the file is written from the record; a bad value refuses the whole lease) and writes the line only when it is known, so a pair of older nodes reads the file as before. (b) `wan.sh MASTER`, once the copied lease has given the address and the route, runs `ip neigh replace <router> lladdr <mac> dev <wan> nud reachable` when the MAC is a valid six-octet unicast address (checked again in the shell): the first packet out needs no ARP round trip. (c) It then starts, before dhcpcd, the gratuitous ARP burst (R-SW-11) and `wan.sh _probe`: `ping -n -D -c 25 -i 0.2 -W 1 -I <wan> <gateway>`, five seconds of gateway pings 0.2 s apart from the shared MAC, which teach every bridge and switch on the way where the MAC is now and make the first answer measurable; one journal line (`dmz-ha`) says `gateway <ip> answered <ms> ms after the notify`, or `did not answer within 5 s of the pivot`. (d) At the same moment `wan.sh _verify` sends a broadcast ARP request for the gateway (`arping -b -f -w 2 -c 2`, never unicast to the remembered MAC) and compares the answering MAC with the neighbour entry: equal logs `the ARP answer confirms <mac>`; different replaces the entry (`ip neigh replace ... nud reachable`) and logs `the ARP answer says <new>, the entry was <old>: replaced`; no answer in 2 s logs that. A provider gateway that changed during the failover then costs one round trip, not the time the kernel trusts a reachable entry (owner, 2026-12-04: "Can we keep the mac handy while we broadcast to find out if it has changed?"). The request carries our address and the shared MAC, so it teaches the bridges too. The standby sends nothing on the WAN (R-SW-2) and the pings and the request start only on a pivot to active. Gap: no rig block yet times the first gateway answer on the rig; the capture of the field pair (docs/dev/FAILOVER-WHITEPAPER.md section 5) is what shows how much of the 0.1 to 1 s after the route is in this removes; a different upstream (a cable modem that filters on the lease) may not benefit.

**R-SW-16** (built; goldens `gateway-ha-shared-wan*` `etc__sysctl.d__90-dmz.conf` and `wan.sh`; rig W.SW1.arp-sysctls, W.SW3.arp-sysctls, W.SW3.physical-arp) No ARP flux: the underlay shall
answer ARP only for its own address and the shared device only for the shared address (`arp_ignore 1`, `arp_announce 2`, `arp_filter 1` on both, 11.3.4 at boot and `quiet_arp` in every
`wan.sh` call).

**R-SW-17** (built; goldens `gateway-ha-shared-wan*` `wan.sh` and `nftables.nft`; rig W.SW3.wan-mcast) A silent WAN: no LLMNR/mDNS/multicast shall leave the box on the shared device or the
underlay (`resolvectl llmnr|mdns <wan> no` in `wan.sh`; the output chain drops and counts locally generated multicast in `wan_mcast`, which must stay 0). Nothing else in dmzd sends multicast
or broadcast on the WAN (dnsdist and Knot answer only; DHCP discovery is the one broadcast, ARP is link level).

**R-SW-20** (built; golden `gateway-ha-shared-wan-lab` `usr__lib__dmz__ha__wan.sh`) With `underlay_address` the underlay shall re-announce its own address in every state (`announce_underlay`
above), so a poisoned neighbour is corrected.

### 11.6.1 dhcpcd config, hook and check script

`/etc/dmz/dhcpcd-wan.conf` (the golden has the comment header): zero or more `whitelist <addr>` lines (one per `wan.dhcp_servers`, preceded by the comment
`# whitelist: wan.dhcp_servers, the only servers whose offers are accepted`), then exactly:
```
allowinterfaces <wan.name>
metric 10
ipv4only
noarp
clientid
lastlease
nohook resolv.conf, hostname, ntp.conf, yp, 10-wpa_supplicant
script /usr/lib/dmz/ha/dhcpcd-hook.sh
```
`metric 10` makes the default route beat the underlay's lab route (metric 1000; dhcpcd's own default is 1000 + ifindex, which lost in rig run 99) and
equals the preset route of `wan.sh` so dhcpcd's route replaces it. `noarp`: no address probing. `clientid`: the client id is the shared MAC.
`lastlease`: a slow ISP does not leave the node without its copied lease. dhcpcd's lease directory is compiled in: `/var/lib/dhcpcd/<wan.name>.lease`.

`dhcpcd-hook.sh` (dhcpcd's script; env `interface`, `reason`, `new_*`): exits 0 unless `$interface` is `<wan.name>`. For `reason` in `BOUND|REBOOT|RENEW|REBIND`:
read the old `LEASE_IP` from the env file; write the env file atomically (`<file>.$$` then `mv -f`) with the six keys of [ha-guard](../contracts/ha-guard.md) 3.5 (values: `new_ip_address`,
`new_subnet_cidr` default 24, the first word of `new_routers`, `new_dhcp_lease_time` default 3600, `new_dhcp_server_identifier`, `date +%s`); if `ha.ack` does not
exist write `date +%s.%N` to it (the first DHCP answer since the last pivot); if an old address existed and differs from the new one: log (`dmz-ha`) `WAN address
changed <old> -> <new>: flushing conntrack entries of the old one` and run `/usr/bin/conntrack -D -q <old>` (errors ignored); then, when the `lan -> wan` NAT rule exists, start
`/usr/bin/dmzctl conn nat-heal --why "dhcpcd $reason on $interface"` in the background ([firewall.md](firewall.md) R-NAT-9). Exit 0.

`wan-check.sh` (keepalived's `dmz_wan_check`): exit 0 if `<wan.name>` does not exist (a standby is never demoted for lacking a WAN it may not have); else the gateway is the
default route's `via` on `<wan>` or `LEASE_ROUTER` from the env file; no gateway: exit 0; else `ping -c 1 -W 1 -I <wan> <gw>` (its exit status).

**R-SW-19** (built; goldens `gateway-ha-shared-wan*` `etc__dmz__dhcpcd-wan.conf` and `wan.sh`; rig W.SW1.route) The shared default route shall have metric 10 and win over any underlay route.

## 11.7 Measurement and `dmzctl ha status`

`dmzctl ha status` with `ha.wan.shared` prints the usual HA block (role, state, maintenance, keepalived, peer, shared addresses, conntrackd) and then:

```
shared WAN
  device     wan0 (macvlan on wan0p, MAC 02:dd:7a:00:0a:99) present                 | "absent on this node"
  guard      ready                                                                   | "<unit state>; no status yet" when the status file is missing
             (+ "  (status file N s old: guard not running?)" when time is older than 5 s)
  hold       off (ended: sync complete)                                              | "ON: <reason>"; off: the reason the last hold ended, never a current state
  syncing    conntrack, lease                                                        | only while syncing
  ready      yes, for 312 s                                                          | "no"
  wan holder self|peer|none
  ll path    ens20 up, peer fe80::1, 0 dropped, key pinned, last heard 0 s ago       | link-local mode only, one line per path (R-SW-36)
  lease      100.64.77.10 via 100.64.77.1, expires 2026-10-25 14:03:11 (in 2970 s)  | "(EXPIRED)" | "none yet"
  takebacks  1 of 3 automatic in the last 3600 s; mode delay, delay 300 s (doubled 1x after failed takebacks)   | mode window: ", window 03:00-04:00"
  STALE      gateway.yml says takeback <mode> <delay s|window>, the running guard uses <mode>: `systemctl reload dmz-ha-guard`   | only when they differ (R-SW-22)
  takeback   <tb_blocked text>                                                       | only when blocked
  last pivot to active at 2026-10-25 13:13:41, 1820 ms from the notify to the first DHCP ACK; lease copied; address 100.64.77.10   | "last pivot none since boot"
  gratuitous ARPs  4 since the last pivot to active
  multicast on the WAN      0 packets dropped                                           | "unknown (nft counter wan_mcast not readable)"; non-zero: "  <-- something on this box talks multicast to the ISP side"
  HA signalling on the WAN  0 packets                                                   | non-zero: "  <-- DEFECT (R-SW-2)"
```
An `ll path` line that is down ends with ` (<reason>)`. The counters are read with `nft -j list counter inet dmz <name>` (the `packets` field). `dmzctl ha takeback [--reset]` prints the answer's `message` and exits 0
when `ok` else 1; without `ha.wan.shared`: user error `takeback needs ha.wan.shared (an HA pair with one shared WAN port)`; an unreachable socket:
`cannot reach the HA guard (<path>): <reason>; is dmz-ha-guard.service running?` (the client waits 2 s, Q-CLI-9). Output of `dmzctl ha status` without `ha.wan.shared` is unchanged.
`dmzctl doctor` also reads the status file: phase `link_down` is a defect (AL-HA-2), a node that is not ready a warning.

**R-SW-13** (built; TestStatusShared_RCLI26, TestStatusShared_RSW13_HoldOffSaysTheHoldEnded, TestStatusSharedStates_RCLI26, TestStatusSharedNoGuardAndCounters_RCLI26, TestTakebackErrors_RCLI26, TestStatusShared_QHA9_ShowsLLPaths;
rig W.SW1.status-text, L1.status-text) `dmzctl ha status` shall show the measurements above.

## 11.8 Requirements in this file

R-SW-1 (11.1), R-SW-2 to R-SW-4 (11.2), R-SW-5 and R-SW-45 (11.3), R-SW-6 to R-SW-9 (11.4), R-SW-10 and R-SW-21 (11.5), R-SW-11, R-SW-16, R-SW-17, R-SW-19, R-SW-20 (11.6), R-SW-13 (11.7),
R-SW-12, R-SW-14, R-SW-15, R-SW-18, R-SW-22 (below), R-SW-34 and R-SW-35 (11.15).

**R-SW-12** (built; TestGoldenRender; goldens `gateway-standalone`, `gateway-ha-vpn`, `gateway-ha-6in4`, `gateway-bird-ha`) Single-node and static-VIP HA configs shall render byte-for-byte as
before (goldens), and start with no new wait; the one deliberate change is HA's `nf_conntrack_tcp_loose = 1` (11.3.4). Nothing of 11.3 is rendered without `ha.wan.shared`.

**R-SW-14** (built; TestResume_RSW14, TestGuard_RSW14_ResumesOnlyAsMasterWithTheSharedDevice) An apply shall never drop the active node's WAN: `keepalived.conf` changes are a reload,
a changed drop-in is a `daemon-reload` only, and a guard restart on the active node resumes as the holder (11.4). Static-VIP HA keeps `restart keepalived`. A dhcpcd config change takes effect
at the next pivot (no handler).

**R-SW-15** (built; TestGuard_RSW15_FlapStateSurvivesARestart, TestGuard_RSW15_PrunedOnLoadAndResetRemovesTheFile, TestGuard_RSW15_ALimitReachedAcrossRestarts, TestGuard_CorruptStateFileIsIgnored,
TestGuard_SaveFailureIsLoggedAndRetried) The flap state (takebacks, failures, latch) shall survive guard restarts and reboots: the takeback state file of [ha-guard](../contracts/ha-guard.md) 3.4.
`dmzctl ha takeback --reset` removes the file.

**R-SW-18** (built; TestChannel_RSW42_Vectors, TestChannel_RSW18_GoodAndSignedErrors, TestChannel_RSW18_Refusals, TestChannel_RSW18_ReplayIsRefused,
TestChannel_RSW18_ForgedOrBrokenAnswersAreNotBelieved, TestSyncChannel_RSW18_LoopbackRoundTrip, TestGuard_RSW18_TheStandbyCopiesTheLeaseWithItsMtime, TestSyncKey_RAPPLY10) The sync channel shall
be authenticated and replay-protected ([ha-guard](../contracts/ha-guard.md) 3.1, the worked example included) with a key that is not the VRRP secret, at least 32 bytes.

**R-SW-22** (built; TestReconfigure_RSW22, TestGuard_RSW22_ReloadKeepsTheStateAndRebindsOnlyWhenItHasTo, TestGuard_WindowTakebackHappensAfterAReload, TestLLPaths_QHA9_ReloadAddsAndRemovesPaths,
TestStatusSharedStates_RCLI26) A config change the guard reads (takeback, witness, peer_lan, sync port or key, role) shall take effect without a pivot: `ha-guard.json` changes, the apply
reloads the guard (SIGHUP, 11.3), state kept; `dmzctl ha status` shows `STALE` when the running guard's takeback mode, window or base delay disagree with gateway.yml (the other settings are not
compared).

## 11.9 Constants

| Name | Value | Where | Note |
|---|---|---|---|
| tick | 1 s | guard loop | observe, step, act, write |
| `LISTEN` | 3.0 s | guard | listen phase |
| `PRIMARY_WAIT` | 10 s | guard | secondary waits for the primary to become active (`wait_primary`) |
| witness wait | 30 s primary, 40 s secondary | guard | `wait_witness` |
| `REEVAL` | 2 s | guard | `link_down` re-evaluation |
| `SYNC_BOUND` | 60 s | guard | sync gate bound |
| `YIELD_BOUND` | 10 s | guard | yield bound |
| `TAKEBACK_BOUND` | 30 s | guard | the primary must be MASTER this long after phase `takeback` started |
| `MIN_READY` | 5 s | guard | window mode: ready this long before the move |
| `LEASE_PULL` | 10 s | guard | the standby's lease copy interval (and after each change of the peer's VRRP state) |
| lease pull retries in sync | 5 x 1 s apart | guard | each `GET /lease` timeout 2.5 s |
| `REPLAY_WINDOW` | 10 s | channel | signed time tolerance both directions; seen-signature memory 20 s |
| `MAX_BODY` | 131072 bytes | channel | larger request: 413 |
| call timeouts | `/state` 1.5 s, `/lease` 2.5 s, `/release` 3 s | channel | |
| ping | `-c 1 -W 1`, subprocess timeout 3 s | guard | `ha.peer` unbound, `peer_lan` and `witness` with `-I <lan.name>` |
| Kea status | 1 s timeout | guard | `/run/kea/kea4-ctrl-socket` |
| conntrackd resync | timeout 10 s | guard | `conntrackd -C /etc/conntrackd/conntrackd.conf -n` |
| `MIN_KEY` | 32 bytes | guard, apply | stripped key |
| `sync_port` default | 7307 | config | forbidden: 22, 53, 67, 3780, 8000; range 1024-65535 |
| takeback defaults | mode delay, delay 300 (>= 30), max 3 (>= 1), period 3600 (>= 60) | config | backoff cap 86400 s |
| VRRP | priority 150 / 100, `advert_int 1`, `nopreempt`, `state BACKUP` | keepalived | wan check: interval 2, timeout 3, fall 3, rise 2, weight -60 |
| shared default route metric | 10 | wan.sh, dhcpcd | underlay default route: 1000 |
| GARP schedule | 0, 0.2, 0.5, 1, 2, 30 s after the pivot's notify | wan.sh | 6 per pivot (R-SW-11); wait for an address up to 120 s each |
| copied lease usable | `left > 10 s` | wan.sh | |
| default shared MAC | `02:dd:7a:00:<vrid:02x>:01` | model | |
| default underlay name | `<wan.name>p` | model | |
| dhcpcd lease | `/var/lib/dhcpcd/<wan.name>.lease` (mode 0640, owner of the directory, mtime = the active node's) | compiled in | |
| control socket | answer within 2 s (client), 5 s per connection (guard) | dmzctl, guard | Q-CLI-9 |
| Paths | [ha-guard](../contracts/ha-guard.md) 3.6 | | |

The link-local heartbeat's constants are in [shared-wan-lease.md](shared-wan-lease.md).

## 11.10 Interfaces

The interfaces of the guard (the sync channel, the control socket, the status JSON, the takeback state file, the lease env file, the runtime files, the pivot record and journal line, the
guard's log lines) are the contract [ha-guard](../contracts/ha-guard.md), 11.10.1 to 11.10.8 carried over with dmzd's additions.

## 11.11 As built: decisions, deviations and what was verified

Where the build chose (the contract above stands):

- **INIT-REBOOT verified** (dhcpcd 10.5.2, dnsmasq as the server, unprivileged namespace lab, `unshare -Urmn`): with the lease file copied to `/var/lib/dhcpcd/<wan.name>.lease` (mtime
  kept) and `clientid`, `noarp`, `ipv4only`, `lastlease` in the config, a fresh dhcpcd on a new macvlan logs `rebinding lease of <address>` and the server sees DHCPREQUEST/DHCPACK
  only, no DISCOVER (first ACK 0.05 to 1.5 s after the start). With the server dead it logs `timed out contacting a DHCP server, using last lease` after 5 s and keeps the address. With
  the address and the default route already on the device (11.6 step 3) dhcpcd takes them over (`changing route`) and confirms the lease. A dhcpcd fallback is not needed.
- **Maintenance and the WAN check under `nopreempt`**: `dmz_maint` has `weight 0` in shared mode (maintenance = FAULT); the WAN check keeps `weight -60` but is informational.
- **An apply never drops the WAN of the active node** (R-SW-14): `systemctl reload keepalived` (SIGHUP; verified with keepalived 2.4.3: the instance stays MASTER, no state change, no notify
  script, VIPs kept; the handler starts keepalived when it is not running).
- **No ARP flux** (R-SW-16, rig run 106): with the kernel default every interface answers ARP for every local address, which showed the physical NIC's own MAC for the shared address (a second
  MAC towards the ISP) and made the shared device answer for the underlay's address. Namespace lab, client asking on the segment: who-has the shared address is answered by the shared
  MAC only, the underlay's address by the underlay's MAC only, a LAN address from the WAN side by nobody.
- **Underlay announcement** (R-SW-20): lab: a client entry `10.77.5.160 lladdr 02:dd:7a:00:0a:99 STALE` became `lladdr 52:54:00:aa:aa:01` after the announcement.
- **Route metric** (R-SW-19): dhcpcd's own default (1000 plus the ifindex) lost to the underlay's lab route (metric 1000) in rig run 99.
- **Takeback details**: `max` and the latch count automatic takebacks only. The command on the *secondary* while it is active releases the WAN to a ready primary (the same hold as
  `POST /release`); on the primary it starts the handover.
- **Teardown** (dmzd, Q-APPLY-8): when a node is switched back to a non-shared config, the apply stops and disables `dmz-ha-guard.service` (earlier it was left running and the unit file
  behind). Plan and goldens are unchanged.
- **The peer's `/state` answer is echoed as sent** in the status JSON's `peer.state` (keys of a newer peer included); no decision reads the extra keys.

**Known limits of the build** (not defects of the contract): the sync gate completes whether or not conntrackd/lease steps worked (logged only); a guard whose HA address does not exist yet
retries the listener every tick but is already `READY`; the apply's check of `auth_pass_file` still accepts any mode with no group/other bits (the sync key is held to 0600/0400).

## 11.13 Open items

What ran on the rig (phase W, SW0 to SW12, runs 113 and 114, 2026-10-26): both nodes on **one Proxmox host** (one bridge, no physical switch) and a fake ISP on `cliw`. What did
not run: reboot variants of SW6 and SW7 (service restarts and kills only), a cross-host run, IPv6, real ISP gear, the standby's own route to the internet, and the teardown back to a
non-shared node. dmzd runs the same phase (`tests/rig/suite_w.py`, SW0 to SW13).

1. **HA with a bird WAN**: never run on the rig and unvetted; accepted in schema 2 ([ha.md](ha.md) R-HA-22, Q-HA-24), refused in schema 1 like all HA.
2. **A standby has no route to the internet** for its own NTP, updates or resolver: decided (Q-HA-4), built for schema 2 as R-SW-35 (rig N10); what is not proven is the internet-through-the-active-node scenario ([ha.md](ha.md) R-HA-23).
3. **DHCPv6 / prefix delegation on a shared WAN** and **IPv6 on the shared WAN in general** (static, SLAAC): refused; the DUID and IA state would need the same copy-to-standby treatment
   as the v4 lease (design open). A 6in4 tunnel on the DHCP address is built in schema 2 (R-SW-1).
4. **Cross-host Proxmox run of phase W**: the two nodes on different hypervisors (real switch in between, MAC learning on a physical path).
5. **Reboot variants of SW6 and SW7** (power-cut stand-ins were service restarts); they need the owner's go for each run.
6. **Real ISP gear**: first-MAC-lock fixtures stand in for a modem/ONT; the physical rig is the proof.
7. **Teardown** when switching a node back from shared mode: the guard is stopped and disabled (Q-APPLY-8); removing the unit file, the dhcpcd config and the macvlan is not verified here.
8. **Guard hardening**: the sync gate could be strict (fail the sync) instead of "wait, then continue"; the guard listening only
   when the HA address exists; `auth_pass_file` held to 0600/0400 like the sync key (breaks installs with other modes). None is needed for the contract above.
9. **Multiple LAN zones with HA** (not specific to a shared WAN: `ha.vip.lan` is one address).
10. **Configuration sync** between the nodes: the shared sections (`firewall`, `vpn`, `dns`, `monitor`, `performance`) are synced over the admin overlay ([ha.md](ha.md) R-HA-18); `ha.wan.mac`,
    `vrid`, `takeback` and `sync_key_file` still must match by hand.

## 11.15 What dmzd adds

**R-SW-34** (built, gap; TestGuard_ReloadDuringListenerCall; Q-HA-5) A reload that moves the sync listener's address, port or key shall not let a listener call that started before it mark the
new address bound: a generation counter, bumped by every rebind request, makes such a call leave the new address to be bound again; the whole reload also holds the daemon's listener lock.
**Gap:** Q-HA-5 also decided that the control socket stays as it was left on exit; dmzd closes its Go unix listener at a clean exit, which by Go's default unlinks the socket file (read
from the code, not tested). A stale socket at the next start is unlinked before the bind in either case.

**R-SW-35** (built; TestSharedWAN_RSW35_QHA44_StandbyRouteIsForTheNodesOwnTraffic; rig N10 (run 170, 1.31.0; rewritten for Q-HA-44; run 1290 on rig-sa, 2.1.23); Q-HA-4, Q-LEASE-6, [Q-HA-44](../decision/Q-HA-44.md)) In a **schema 2** document a node with a shared WAN shall have `default via <ha.vip.lan> dev <lan>` in **table 2000** while standby, for its **own** traffic only: the BACKUP (and FAULT) pivot adds it and the policy rule `iif lo lookup 2000 pref 32770` (after the main table, so the node's specific routes, bird's included, come first), and the MASTER pivot removes the route before the shared WAN comes up (`wan.sh`, rendered by `internal/render/sharedwan.go`). It is **not** in the main table (it was, with metric 2000, until 2.1.7): there it forwarded a client's packets between the two nodes at a takeover, out of the LAN with no NAT (report-84, failover8). The active node treats the standby as one more LAN host (no ruleset change). **The replies (report-112):** they come back through the VIP with the internet's addresses, so the standby's antispoof leaves a packet addressed to the node's own LAN address to a second chain after conntrack (`antispoof_new`: only a NEW flow with a foreign source is dropped), and the BACKUP and FAULT pivots add `rule add from <own LAN address> lookup 2000 pref 32769`, which gives the kernel's reverse-path check the road back through the VIP (`TestSharedWAN_RSW35_StandbyReplyIsNotSpoofed`). Schema 1 keeps the earlier `wan.sh` byte for byte (DEVIATIONS row). Rig N10 shows the route in table 2000 and none in main on the BACKUP, and none in table 2000 on the MASTER; the standby's own traffic reaching the internet through the active node is the rig block `N10.standby-internet*` (report-111, report-112; the fixes are in 2.1.55 and 2.1.56, the proof is pending), and the route gone right after a pivot is not yet shown (phase W scenario).

**R-SW-48** (built; TestSharedWAN_RSW48_QHA44_TransitWithoutAWANIsBlackholed; rig N10.transit-blackholed, N10.transit-control, N10.master-forwards (run 1290 on rig-sa, 2.1.23; rig-sa's main table holds the rig's own management default, which every packet consults first, so there the block checks tables 2000 and 2001 and the rule); [Q-HA-44](../decision/Q-HA-44.md), report-84) **Transit with no WAN is dropped silently.** A shared-WAN node that has been standby shall drop what it would forward to the internet without a WAN: the BACKUP and FAULT pivots, in the same single `ip -force -batch` call as R-SW-35's route and before the WAN goes, add a `blackhole default` route in **table 2001** and the rule `lookup 2001 pref 32771`, the last table every packet consults. The MASTER pivot leaves them: the WAN's own default is in the main table, which comes first. A forwarded packet then has no route and is dropped before conntrack confirms it: no ICMP unreachable to the client (which a connected UDP socket would report as an error) and no conntrack entry without NAT. The blackhole is not in the main table, where it would also catch the node's own packets (the kernel does not apply `suppress_prefixlength` to an error route; checked in a network namespace, 2026-12-04). Routed transit that has a specific route (a bird or static route) is unaffected. Gap: the rig shows the routes and `ip route get`, not the frames of a takeover; the check that a UDP flow keeps its source port across a takeover and a failback is not built.
