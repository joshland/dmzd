# PATHS: paths

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

An index, not a source of requirements: each row points to the area that specifies the path or value. Where a row and the area file
disagree, the area file wins. Exact content of rendered files: the goldens (`tests/golden/<example>/`, one file per path with `/` written as
`__`, and `plan.json`). Sources of this index: every golden `plan.json`, the renderers, the
apply engine and the runtime code. All paths are as on the host (the apply engine and `DMZ_ROOT` prefix them in tests).

Columns: **Mode** octal; **Own** owner:group; **C** plan component (12-apply R-APPLY-5); **Notify** handlers (12-apply R-APPLY-29);
**Val** = has a `validate` command (12-apply R-APPLY-25); **When** = the condition under which it is rendered. Placeholders: `<ns>` VPN
namespace, `<t>` WireGuard tunnel, `<l>` a `links:` entry, `<z>` LAN zone suffix (`""` for the first LAN, `-<zone>` for the others),
`<w>` `wan.name`, `<tun>` 6in4 device name (`he-<w>` in the goldens).

## 16.1 Files in the plan (installed by the apply)

| Path | Mode | Own | C | Notify | Val | When | Area |
|---|---|---|---|---|---|---|---|
| `/etc/dmz/nftables.hold` | 0644 | root:root | hold | | nft | always | 04-firewall |
| `/etc/systemd/system/nftables.service.d/dmz.conf` | 0644 | root:root | hold | daemon-reload | | always | 04-firewall |
| `/etc/dmz/nftables.nft` | 0644 | root:root | firewall | reload nftables | nft | always | 04-firewall |
| `/etc/nftables.conf` | 0644 | root:root | firewall | reload nftables | | always | 04-firewall |
| `/etc/sysctl.d/90-dmz.conf` | 0644 | root:root | network | reload sysctl | | always | 03-network |
| `/etc/modules-load.d/dmz.conf` | 0644 | root:root | network | | | always | 03-network |
| `/etc/systemd/system/dmz-nic-tune.service` | 0644 | root:root | network | daemon-reload, restart dmz-nic-tune | | always | 03-network |
| `/usr/lib/dmz/shaping.sh` | 0755 | root:root | network | apply shaping | | `wan.shaping` (schema 2) | 03-network |
| `/etc/systemd/system/dmz-shaping.service` | 0644 | root:root | network | daemon-reload | | `wan.shaping` without HA | 03-network |
| `/etc/systemd/system/dmz-shaping-sample.service`, `.timer` | 0644 | root:root | network | daemon-reload | | `wan.shaping` | 03-network |
| `/etc/systemd/network/10-dmz-wan.link` | 0644 | root:root | network | reload networkd | | WAN matched (not `link:`) | 03-network |
| `/etc/systemd/network/10-dmz-wan.network` | 0644 | root:root | network | reload networkd | | always | 03-network |
| `/etc/systemd/network/10-dmz-wan-shared.network` | 0644 | root:root | network | reload networkd | | `ha.wan.shared` | 11-shared-wan |
| `/etc/systemd/network/10-dmz-lan<z>.link` | 0644 | root:root | network | reload networkd | | LAN matched | 03-network |
| `/etc/systemd/network/10-dmz-lan<z>.network` | 0644 | root:root | network | reload networkd | | per LAN | 03-network |
| `/etc/systemd/network/10-dmz-ha.link`, `10-dmz-ha.network` | 0644 | root:root | network | reload networkd | | HA (`.link` when matched) | 10-ha |
| `/etc/systemd/network/05-dmz-link-<l>.netdev` | 0644 | root:root | network | reload networkd | | `<l>` kind vlan, bond, bridge | 03-network |
| `/etc/systemd/network/10-dmz-link-<l>.link` | 0644 | root:root | network | reload networkd | | `<l>` kind ethernet | 03-network |
| `/etc/systemd/network/10-dmz-link-<l>.network` | 0644 | root:root | network | reload networkd | | per link | 03-network |
| `/etc/systemd/network/10-dmz-member-<l>-<i>.network` | 0644 | root:root | network | reload networkd | | bond/bridge member `<i>` matched by MAC or name | 03-network |
| `/etc/systemd/network/05-dmz-tunnel-<tun>.netdev`, `10-dmz-tunnel-<tun>.network` | 0644 | root:root | network | reload networkd | | `wan.ipv6.mode: tunnel` | 07-ipv6 |
| `/etc/dmz/he-update.json` | 0644 | root:root | network | | | tunnel with `update` | 07-ipv6 |
| `/etc/systemd/system/dmz-he-update.service`, `.timer` | 0644 | root:root | network | daemon-reload | | tunnel with `update` | 07-ipv6 |
| `/etc/kea/kea-dhcp4.conf` | 0640 | root:kea | dhcp | restart kea | kea | any LAN with DHCP | 05-dhcp |
| `/etc/chrony.conf` | 0644 | root:root | time | restart chrony | chrony | schema 2 | time.md R-TIME-3 |
| `/etc/dmz/time/active.sources`, `follower.sources` | 0644 | root:root | time | restart chrony | | schema 2 and `ha.wan.shared` | time.md R-TIME-11 |
| `/usr/lib/dmz/time/role.sh` | 0755 | root:root | time | | | schema 2 and `ha.wan.shared` | time.md R-TIME-11 |
| `/etc/systemd/system/chronyd.service.d/dmz-time.conf` | 0644 | root:root | time | daemon-reload, restart chrony | | schema 2 and `ha.wan.shared` | time.md R-TIME-11 |
| `/etc/dnsdist.conf` | 0644 | root:root | dns | restart dnsdist | dnsdist | any LAN with DNS | 06-dns |
| `/etc/dmz/dns-overrides.lua` | 0644 | root:root | dns | reload dnsdist | | any LAN with DNS | 06-dns |
| `/etc/dmz/dns-client.lua` | 0600 | root:root | dns | | | any LAN with DNS | 06-dns |
| `/etc/knot-resolver/config.yaml` | 0644 | root:root | dns | restart knot-resolver | kresctl | any LAN with DNS | 06-dns |
| `/etc/systemd/system/dnsdist.service.d/dmz-logns.conf` | 0644 | root:root | dns | daemon-reload, restart dnsdist | | query log on | 06-dns, 14-logging |
| `/etc/systemd/journald@dmz-dns.conf` | 0644 | root:root | dns | restart journald@dmz-dns | | query log on | 14-logging |
| `/etc/bird/dmz-vpn.conf` | 0644 | root:root | bird | reload bird | bird | bird used | 09-bird |
| `/etc/bird/dmz-example.conf` | 0644 | root:root | bird | | | bird used | 09-bird |
| `/etc/systemd/system/bird.service.d/dmz-ha.conf` | 0644 | root:root | bird | daemon-reload, reload bird | | bird and HA | 09-bird |
| `/usr/lib/dmz/ha/bird-gate.sh` | 0755 | root:root | bird | | | bird and HA | 09-bird |
| `/etc/systemd/system/dmz-vpn@.service` | 0644 | root:root | vpn | daemon-reload | | any VPN namespace | 08-vpn |
| `/etc/dmz/vpn/<ns>.json` | 0640 | root:root | vpn | `vpn:<ns>` | | per namespace | 08-vpn |
| `/etc/dmz/vpn/<ns>.nft` | 0640 | root:root | vpn | `vpn:<ns>` | nft | per namespace | 08-vpn |
| `/etc/systemd/network/20-dmz-vh-<ns>.network` | 0644 | root:root | vpn | reload networkd | | per namespace | 08-vpn |
| `/etc/keepalived/keepalived.conf` | 0600 | root:root | ha | restart keepalived (static VIP), reload keepalived (shared WAN) | keepalived | HA; contains `@@HA_SECRET@@` | 10-ha, 11-shared-wan |
| `/etc/systemd/system/keepalived.service.d/dmz-ha.conf` | 0644 | root:root | ha | daemon-reload, + restart keepalived (static VIP only) | | HA | 10-ha |
| `/usr/lib/dmz/ha/notify.sh` | 0755 | root:root | ha | | | HA | 10-ha |
| `/etc/conntrackd/conntrackd.conf` | 0644 | root:root | ha | restart conntrackd | | HA | 10-ha |
| `/etc/systemd/system/conntrackd.service.d/dmz-ha.conf` | 0644 | root:root | ha | daemon-reload, restart conntrackd | | HA | 10-ha |
| `/etc/radvd.conf` | 0644 | root:root | ha | | | HA and a LAN with RA | 07-ipv6 |
| `/usr/lib/dmz/ha/ipv6.sh` | 0755 | root:root | ha | | | HA with an IPv6 piece that follows VRRP (tunnel, gateway address, radvd) | 07-ipv6 |
| `/etc/dmz/dhcpcd-wan.conf` | 0644 | root:root | ha | | | `ha.wan.shared` | 11-shared-wan |
| `/etc/dmz/ha-guard.json` | 0644 | root:root | ha | reload dmz-ha-guard | | `ha.wan.shared` | 11-shared-wan |
| `/etc/systemd/system/dmz-ha-guard.service` | 0644 | root:root | ha | daemon-reload, restart dmz-ha-guard | | `ha.wan.shared` | 11-shared-wan |
| `/usr/lib/dmz/ha/wan.sh`, `wan-check.sh`, `dhcpcd-hook.sh` | 0755 | root:root | ha | | | `ha.wan.shared` | 11-shared-wan |

Validate commands: nft = `/usr/bin/nft -c -f %s`, kea = `kea-dhcp4 -t %s`, dnsdist = `dnsdist --check-config -C %s`, kresctl =
`kresctl validate %s`, keepalived = `keepalived -t -f %s`, bird = `bird -p -c %s`.

## 16.2 Files the apply writes outside the plan

| Path | Mode | Own | Written by | Rule | Area |
|---|---|---|---|---|---|
| `/etc/dmz/wg/`, `/etc/dmz/wg/<t>/` | 0700 dir | root | apply, vpn component | always enforced | R-APPLY-35 |
| `/etc/dmz/wg/<t>/private.key` | 0600 | root:root | apply (`wg genkey`), once | never rewritten by the apply | R-APPLY-35, 08-vpn |
| `/etc/dmz/wg/<t>/public.key` | 0644 | root:root | apply (`wg pubkey`), once | | R-APPLY-35 |
| `/etc/dmz/dns-console.key` | 0640 | root:dnsdist | apply, dns component, once (`openssl rand -base64 32`) | 0600 root:root until the group exists | R-APPLY-36, 06-dns |
| `/run/dmz/` | dir | root | apply (ha component), unit `ExecStartPre=mkdir -p` | tmpfs | R-APPLY-37 |
| `/run/dmz/ha.maint` | 0644 | root:root | apply seeds `0\n` when missing; `dmzctl ha maintenance on` / `off` writes `1\n`/`0\n` | keepalived `track_file` | R-APPLY-37, 10-ha |
| `/etc/bird.conf` | symlink | | apply, bird component | to `bird.config_file` | R-APPLY-38 |
| `/etc/bird.conf.dmz-orig` | preserved | | apply, once | copy of a regular `/etc/bird.conf` | R-APPLY-38 |
| `/etc/systemd/resolved.conf.d/dmz-nostub.conf` | umask | root | apply, dns component | `[Resolve]\nDNSStubListener=no\n`; never removed | R-APPLY-39 |
| `/etc/resolv.conf` | 0644 | root | apply (port-53 step: copy of `/run/systemd/resolve/resolv.conf` via `/etc/resolv.conf.dmz-new`; finalize: managed list) | | R-APPLY-39, 40 |
| `/usr/bin/dmzctl`, `dmz-setup`, `dmz-client`, `dmz-vpn`, `dmz-ha-guard` | 0755 | root:root | apply, tools | `bin/dmz*` | R-APPLY-44 |

## 16.3 Operator-supplied files (read)

| Path | Mode required | Read by | Area |
|---|---|---|---|
| `/etc/dmz/gateway.yml` | 0644 as written by `dmz-setup`/`dmzctl` | everything | 01-config |
| `/etc/dmz/gateway.yml.bak` | 0600 | written by every `dmzctl` config edit (previous file) | 13-cli |
| `ha.auth_pass_file` (`dmz-setup`: `/etc/dmz/ha/vrrp.secret`) | no group/other bits, root; 1 to 8 characters | apply (R-APPLY-10), substituted into keepalived.conf | 10-ha |
| `ha.sync_key_file` | exactly 0600 or 0400, root; >= 32 bytes | apply (R-APPLY-10), dmz-ha-guard | 11-shared-wan |
| `bird.config_file` | | bird via the `/etc/bird.conf` link | 09-bird |
| tunnel `password_file` (example `/etc/dmz/he/update.secret`) | no group/other bits; root or the caller | `dmzctl ipv6 tunnel update` | 07-ipv6 |
| `/etc/dmz/wg/<t>/<peer>.psk` | 0600 | dmz-vpn (when present) | 08-vpn |
| `/etc/dmz/dns-leases.lua` | 0644 | dnsdist `dmzReload()`; written by `dmzctl dns leases --sync` | 06-dns |

## 16.4 Run-time state written by dmzd's programs

| Path | Mode | Writer | Persistence | Area |
|---|---|---|---|---|
| `/run/dmz/ha.state` | | `notify.sh` | tmpfs | 10-ha |
| `/run/dmz/ha.hold`, `ha.wan` (guarded VIP pair, R-HA-25), `ha.guard`, `ha.pivot`, `ha.garp`, `ha.ack`, `ha.burst.pid`, `wan.lock` | see 11-shared-wan 11.10.6 | guard, `wan.sh`, hook | tmpfs | 11-shared-wan |
| `/var/lib/dmz/` | dir | `StateDirectory=dmz`, scripts | persistent | |
| `/var/lib/dmz/he-update.json` | umask | `dmzctl ipv6 tunnel update` | persistent | 07-ipv6 |
| `/var/lib/dmz/ha-takeback.json`, `/var/lib/dmz/wan-lease.env` | see 11.10.4, 11.10.5 | guard, hook | persistent | 11-shared-wan |
| `/var/lib/dhcpcd/<w>.lease` | 0640 | dhcpcd (shared WAN) | persistent | 11-shared-wan |
| `/var/lib/dmz/vpn/requests/` and `<name>.json` | 0700 dir, 0600 | `dmzctl vpn request` | persistent | 08-vpn |
| `/etc/dmz/wg/<t>/private.key.prev` | 0600 | `dmzctl vpn key rotate` (old key; operator deletes) | persistent | 08-vpn |
| `/var/lib/kea/kea-leases4.csv` | Kea's | Kea (memfile) | persistent | 05-dhcp |
| journal namespace `dmz-dns` | journald | dnsdist query log | persistent (`Storage=persistent`) | 14-logging |
| `~/.config/dmz-client/` (root: `/etc/dmz-client/`) | 0600 files | `dmz-client` | client host | 13-cli |
| `~/.dmzd/` (0700): `webbs.log`, `webbs.log.1`, `webbs.state` | 0600 files | `dmzd-webbs`, of the operating user (R-WEB-41, R-WEB-42); the certificate and key stay in `~/.config/dmz-webbs/` | the box being set up | webbs |
| netns `<ns>`, veth `vh-<ns>` / `host0` | | `dmz-vpn up` | until `down` | 08-vpn |

## 16.5 Sockets and listening ports

| Endpoint | Owner | Area |
|---|---|---|
| UDP/TCP `0.0.0.0:53` (and `[::]:53` with IPv6) | dnsdist | 06-dns |
| TCP `127.0.0.1:5199` (console, key `/etc/dmz/dns-console.key`) | dnsdist | 06-dns |
| UDP/TCP `127.0.0.1:5301` | Knot Resolver (backend) | 06-dns |
| `/run/kea/kea4-ctrl-socket` | Kea control socket | 05-dhcp |
| TCP 8000 on the HA link | Kea HA listener | 05-dhcp, 10-ha |
| UDP 3780 on the HA link | conntrackd sync | 10-ha |
| `/run/conntrackd.ctl` | conntrackd control | 10-ha |
| TCP `sync_port` (default 7307) on the HA link | dmz-ha-guard sync channel | 11-shared-wan |
| `/run/dmz/ha-guard.sock` | dmz-ha-guard control | 11-shared-wan |
| UDP WireGuard listen ports (new tunnels from 51820 up) | dmz-vpn | 08-vpn |
| nflog group `monitor.nflog_group` (default 1) | nftables `log group` | 14-logging |

## 16.6 Units and timers

| Unit | Source | Plan service (enabled, state) | Component | Area |
|---|---|---|---|---|
| `systemd-networkd.service` | systemd | true, started | network | 03-network |
| `dmz-nic-tune.service` | rendered | true, started | network | 03-network |
| `dmz-shaping.service` | rendered | `wan.shaping` without HA: true, started | network | 03-network |
| `dmz-shaping-sample.timer` (+ `.service`) | rendered | not in the plan: the script starts and stops it | network | 03-network |
| `dmz-he-update.timer` (+ `.service`, oneshot) | rendered | true, started (timer) | network | 07-ipv6 |
| `nftables.service` | package + drop-in | true, null (listed for `hold` and `firewall`) | hold, firewall | R-APPLY-33 |
| `kea-dhcp4.service` | package | true, started / false, stopped | dhcp | 05-dhcp |
| `chronyd.service` | package | true, started (schema 2) | time | time.md R-TIME-3 |
| `dnsdist.service` (+ drop-in) | package | true, started / false, stopped | dns | 06-dns |
| `knot-resolver.service` | package | true, started / false, stopped | dns | 06-dns |
| `systemd-journald@dmz-dns.service` | systemd | not in the plan (handler only) | | 14-logging |
| `bird.service` (+ drop-in with HA) | package | true, started; never stopped | bird | 09-bird |
| `dmz-vpn@<ns>.service` | rendered template | true, started | vpn | 08-vpn |
| `keepalived.service` (+ drop-in) | package | true, started / false, stopped | ha | 10-ha |
| `conntrackd.service` (+ drop-in) | package | true, started / false, stopped | ha | 10-ha |
| `radvd.service` | package | HA: false, null; IPv6 without HA: false, stopped | ha | 07-ipv6 |
| `dmz-ha-guard.service` | rendered | true, started | ha | 11-shared-wan |
| `systemd-resolved.service` | systemd | not in the plan: restarted, then disabled and stopped | | R-APPLY-39, 40 |
| `NetworkManager.service`, `netctl@*.service`, `netctl-auto@*.service` | | must not be active | | R-APPLY-14 |

## 16.7 Owned globs (stale removal, R-APPLY-41)

Always: `/etc/bird/dmz-example.conf`, `/etc/bird/dmz-vpn.conf`, `/etc/conntrackd/conntrackd.conf`, `/etc/dmz/dns-client.lua`,
`/etc/dmz/dns-overrides.lua`, `/etc/dmz/he-update.json`, `/etc/dmz/nftables.hold`, `/etc/dmz/nftables.nft`, `/etc/dmz/vpn/*.json`,
`/etc/dmz/vpn/*.nft`, `/etc/dnsdist.conf`, `/etc/kea/kea-dhcp4.conf`, `/etc/keepalived/keepalived.conf`, `/etc/knot-resolver/config.yaml`,
`/etc/modules-load.d/dmz.conf`, `/etc/radvd.conf`, `/etc/sysctl.d/90-dmz.conf`, `/etc/systemd/journald@dmz-dns.conf`,
`/etc/systemd/network/*-dmz-*`, `/etc/systemd/network/*-dmz-vh-*.network`, `/etc/systemd/system/bird.service.d/dmz-ha.conf`,
`/etc/systemd/system/conntrackd.service.d/dmz-ha.conf`, `/etc/systemd/system/dmz-he-update.service`, `/etc/systemd/system/dmz-he-update.timer`,
`/etc/systemd/system/dmz-nic-tune.service`, `/etc/systemd/system/dnsdist.service.d/dmz-logns.conf`,
`/etc/systemd/system/keepalived.service.d/dmz-*.conf`, `/etc/systemd/system/knot-resolver.service.d/dmz-*.conf` (an earlier release's drop-in),
`/etc/systemd/system/nftables.service.d/dmz.conf`, `/usr/lib/dmz/ha/*` (30 patterns).
Only with `ha.wan.shared`: `/etc/dmz/dhcpcd-wan.conf`, `/etc/systemd/system/dmz-ha-guard.service`, `/etc/dmz/ha-guard.json`.
Only with `wan.shaping`: `/usr/lib/dmz/shaping.sh`, `/etc/systemd/system/dmz-shaping.service`, `/etc/systemd/system/dmz-shaping-sample.service`, `/etc/systemd/system/dmz-shaping-sample.timer`; the engine removes these four when `wan.shaping` goes, owned or not (R-APPLY-60).
Not owned (never removed): `/etc/systemd/system/dmz-vpn@.service`, everything in 16.2 to 16.4.

## 16.8 Programs the units and scripts call

`/usr/bin/dmzctl` (dmz-he-update.service), `/usr/bin/dmz-vpn` (dmz-vpn@.service), `/usr/bin/dmz-ha-guard` (dmz-ha-guard.service),
`/usr/bin/nft`, `/usr/bin/ethtool`, `/usr/bin/conntrackd`, `/usr/bin/conntrack`, `/usr/bin/dhcpcd`, `/usr/bin/arping`, `/usr/bin/ping`,
`/usr/bin/mkdir`, `/usr/lib/dmz/ha/*.sh`. The apply itself calls `nft`, `ip`, `systemctl`, `networkctl`, `sysctl`, `pacman`, `wg`, `openssl`,
`ss`, `dnsdist`, `journalctl`, `runuser`, and the validate commands of 16.1.

## 16.9 Constants

Apply engine (12-apply):

| Constant | Value | R-ID |
|---|---|---|
| hold ruleset loaded when | `nft list table inet dmz` exits non-zero | R-APPLY-13 |
| virtual-link wait | 21 attempts (1 + 20 retries), 1 s apart, `ip link show <name>` | R-APPLY-18 |
| try-restart list | kea-dhcp4, knot-resolver, dnsdist (and keepalived, conntrackd when a dropped link is one they bind) | R-APPLY-19 |
| virtual-link kinds compared | vlan, bond, bridge, sit | R-APPLY-15 |
| HA secret length | 1 to 8 characters (VRRP PASS) | R-APPLY-10 |
| HA sync key length | >= 32 bytes (`MIN_KEY`) | R-APPLY-10, 11-shared-wan 11.9 |
| HA sync key modes | 0600, 0400 | R-APPLY-10 |
| secret placeholder | `@@HA_SECRET@@` | R-APPLY-26 |
| console key | `openssl rand -base64 32`, root:dnsdist 0640 | R-APPLY-36 |
| `ha.maint` seed | `0\n`, 0644 | R-APPLY-37 |
| base packages | nftables, iproute2, python-yaml | R-APPLY-43 |
| known components | hold, system, network, firewall, dhcp, dns, time, bird, vpn, ha | R-APPLY-23 |
| runtime directories | /etc/bird, /etc/keepalived, /etc/conntrackd, /usr/lib/dmz/ha, /etc/dmz/vpn | R-APPLY-12 |
| `reload dnsdist` success | stdout contains `reloaded` | R-APPLY-30 |
| stub detection | `ss -H -lun` matches `127\.0\.0\.5(3|4)(%lo)?:53` | R-APPLY-39 |
| `dmzctl` command timeout (`common.run`) | 30 s default | 13-cli |

Other areas (the value is specified there; this is a pointer):

| Constant | Value | Area |
|---|---|---|
| nftables table | `inet dmz` | 04-firewall |
| hold ruleset ICMP limits | echo-request 5/s; ICMPv6 set 50/s | 04-firewall |
| dnsdist console / Knot backend | `127.0.0.1:5199` / `127.0.0.1:5301` | 06-dns |
| health name | `dmz-health.invalid` | 06-dns |
| DNS query-log retention default | 14 days (`MaxRetentionSec=336h`) | 06-dns, 14-logging |
| Kea HA listener | TCP 8000 | 05-dhcp |
| conntrackd sync | UDP 3780 | 10-ha |
| VRRP `vrid` default | 10 | 10-ha |
| nflog group default | 1 | 14-logging |
| WireGuard first listen port | 51820 | 08-vpn |
| WireGuard handshake "up" | newer than 180 s | 13-cli |
| 6in4 update timer | `OnBootSec=1min`, `OnUnitActiveSec=5min`, `AccuracySec=10s` | 07-ipv6 |
| shared WAN (guard timers, sync port 7307, VRRP priorities, GARP schedule, metrics, default MAC) | | 11-shared-wan 11.9 (not copied here) |

## Deviations from earlier documents

- `/etc/dmz/ha/sync.key` is the operator's choice of `ha.sync_key_file` (no default path; `dmz-setup` writes only `/etc/dmz/ha/vrrp.secret`).
- The files written outside the plan (16.2): the resolved drop-in, `/etc/bird.conf.dmz-orig`
  and the tools under `/usr/bin` are never removed by dmzd.
