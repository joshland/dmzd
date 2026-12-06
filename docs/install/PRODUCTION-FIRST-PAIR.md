# The first production pair: shared-ha, internal BGP, DHCP relay, DNS

For the topology `[public]-[private1 + bgp]-[bgp-router]-[private2]`: one shared WAN address (the ISP lets one MAC and one DHCP address through), the firewall pair on private1 (the DMZ, with the VIP), a BGP router behind it that learns private2 and a site-to-site WireGuard branch (the remote routes are static in WireGuard and reach the firewall over BGP).
Almost all clients are on private2, so they come through the router: DHCP by relay, DNS and time from the firewall, NAT to the public address, and a few DNATs from the public address to private2 hosts.
Written 2026-11-17 for the owner's first field test. It is a runbook, not a spec: the requirements are R-HA-*, R-NAT-7, R-RTG-*, R-DHCP-10 and the files named below.

## What the rigs have proved, and what they have not

| Part | Proof |
|---|---|
| Shared-WAN pair: planned failover 0.5 to 0.9 s, hard failure 9 to 10 s (20 ms probe, run 579) | rig SA phases W, S, L, N |
| Held connections through a hard failover: 5 000 kept, 20 000 lose 21, 50 000 lose most | rig SA torture runs (docs/dev/summaries/2026-11-17-failover-fine.md) |
| BGP on a vip-ha pair | rig 1 phase H |
| BGP on a shared-WAN pair | rig SA phase H (written 1.40.30, first run queued) |
| `remote_networks`, NAT of clients behind a router, DNAT to private2 | render and validate tests (R-NAT-7); no rig run yet |
| DHCP relay | rig 1 phase N and the relay tests; a relay on an HA pair points at both nodes, never the VIP (R-DHCP-10) |
| Hurricane Electric on shared-ha | rig SA phase M with real keys; needs the update key in place |
| Several BGP neighbors | tests only (tests/rig/bgpmulti.py); phase O written and run green (run 586), O6 firewall and O7 peer down/up blocks added, not yet run |

Treat the pair as a first field test: keep the old firewall racked and cabled for a day.

## 1. Before you go

- The ISP gateway: note what it allows (one MAC, one DHCP lease). The pair presents `ha.wan.mac` (default `02:dd:7a:00:<vrid>:01`). If the old firewall's MAC is the one the ISP knows, power it down first or the ISP will see two.
- Two nodes with three NICs each: WAN, LAN (private1), and a direct cable for the HA link. Take the MACs (`ip -br link`).
- Secrets, never in the config: the VRRP secret (`/etc/dmz/ha/vrrp.secret`), the guard's sync key (`/etc/dmz/ha/sync.key`, at least 32 bytes, the same on both nodes, mode 0600), and for Hurricane Electric the update key (`/etc/dmz/he/update.secret`). Directories are 0700.
- The BGP router at 10.20.0.9 (adjust): its session to the firewall pair uses each node's own LAN address, not the VIP. Give it both neighbors (10.20.0.2, 10.20.0.3), each with the firewall AS.

## 2. Install, unsigned

Packages are not signed yet. Follow [INSTALL.md](INSTALL.md) "Until the packages are signed": download the packages and `SHA256SUMS` from the release (or build from the tag with `makepkg -s` in `packaging/arch`), `sha256sum -c`, then `pacman -U`. Do the same on both nodes and check that both run the same version (`dmzd --version`).

## 3. Configuration

Starter `node.yml` (and `dmzd.yml`) for the primary (the secondary has `role: secondary`, its own `lan.address` 10.20.0.3/24, `ha.interface.address` 192.168.255.2/30, `ha.peer` 192.168.255.1, `ha.peer_lan` 10.20.0.2, its own `router_id`, and the same `ha.wan.mac`).
It is shown as one document and validates with `dmzctl validate`; written to the box (`dmzctl edit`, `dmzctl migrate split`) it splits as [TWO-FILES.md](TWO-FILES.md) says, and `lan.dhcp` (the pool, the relay subnets) goes to `dmzd.yml` as `zones.lan0.dhcp`, the same on both nodes (R-CFG-62). Replace the MACs, addresses, ASNs and networks with yours:

```yaml
schema_version: 2
hostname: fw-a
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  name: wan0
  mode: gateway
  address: dhcp
  dns: [9.9.9.9, 149.112.112.112]
lan:
  match: {mac: "aa:bb:cc:dd:ee:02"}
  name: lan0
  address: 10.20.0.2/24
  domain: lan.example.net
  dhcp:
    enabled: true
    range: 10.20.0.100 - 10.20.0.199
    relay_subnets:
      - {subnet: 10.60.1.0/24, range: 10.60.1.10 - 10.60.1.250, via: 10.20.0.9}
  dns: {enabled: true}
  remote_networks: [10.40.0.0/16, 10.50.1.0/24]
ha:
  enabled: true
  role: primary
  interface: {match: {mac: "aa:bb:cc:dd:ee:03"}, name: ha0, address: 192.168.255.1/30}
  peer: 192.168.255.2
  vip:
    lan: 10.20.0.1/24                  # no vip.wan: the DHCP address is the shared WAN address
  vrid: 10
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  wan:
    shared: true
    mac: "02:dd:7a:00:0a:99"           # what the ISP sees (default: 02:dd:7a:00:<vrid>:01)
  peer_lan: 10.20.0.3                  # the peer's own LAN address: the second heartbeat path
  witness: 10.20.0.5                   # optional tie-breaker host on the LAN
  takeback:
    mode: delay                        # delay | manual | window
    delay: 300
  sync_port: 7307
  sync_key_file: /etc/dmz/ha/sync.key    # HMAC key of the guard's sync channel: >= 32 bytes, mode 0600, the same on both nodes (not the VRRP secret)
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
  port_forwards:
    - {proto: tcp, port: 8443, to: 10.40.0.10, to_port: 443}

routing:
  router_id: 10.20.0.2
  bgp:
    enabled: true
    asn: 65001
    neighbors:
      - {name: edge, address: 10.20.0.9, asn: 65100, source: lan0, import: bgp-in}
  filters:
    - {name: bgp-in, rules: [{match: 10.40.0.0/16, action: accept}, {match: 10.50.1.0/24, action: accept}]}
```

What each part is for:

- `lan.remote_networks` names private2 and the branch. It is not a route: BGP supplies those. It makes them served clients: masquerade, DNS, time service and antispoof (R-NAT-7). Keep it in step with the BGP import filter (docs/admin/BGP.md "Networks behind the router").
- `lan.dhcp.relay_subnets` is DHCP by relay for subnets behind the router. Point the router's helper address at **both** nodes' LAN addresses, never at the VIP.
- `firewall.port_forwards` is a DNAT from the public address to a private2 host (`to` must lie in a network behind the router, which `remote_networks` declares).
- The DNS ACL and chrony `allow` lines follow the client networks; the clients use the VIP (10.20.0.1) as resolver.
- Add VPN and Hurricane Electric as in their documents; both need the update key / peer keys in place before the apply. HE needs IPv6 on the WAN side of the underlay.

## 4. Bring-up

1. On both nodes: write the secrets, then `dmzctl validate` and `dmzctl host check`.
2. Primary first: `dmzctl host adopt --write` is optional, you already have the file; use `dmzctl host takeover` then `dmzctl host confirm` (a timer rolls back if you do not confirm).
3. Secondary the same way, then `dmzctl ha pair` on one node (link-local pairing, see [HA-SETUP.md](HA-SETUP.md)).
4. `dmzctl ha status` on both: one MASTER, one BACKUP, the guard in sync.
5. The router: bring up its BGP sessions to both nodes. `birdc show protocols` on the nodes.

## 5. Verify

| Check | Command | Expect |
|---|---|---|
| One MAC and one address on the WAN | `ip -br addr show wan0` (active node only) | the shared MAC, the DHCP address |
| Pair | `dmzctl ha status` | MASTER + BACKUP, no sync error |
| BGP | `birdc show route protocol edge` | 10.40.0.0/16 and 10.50.1.0/24, from both sessions; the standby is the longer path (R-RTG-8) |
| NAT | from a private2 client: `curl ifconfig.me` | the public address |
| DNS | `dig @10.20.0.1 example.org` from private2 | answer |
| DHCP by relay | a private2 client renews | lease from the relay's range, both nodes can serve |
| DNAT | from outside: `nc -vz <public> 8443` | reaches the private2 host |
| Failover | `dmzctl ha failover` on the active node (planned), then watch from a client | under 1 s of loss on planned; established TCP survives |
| Config clean | `dmzctl doctor` | no errors |

## 6. Roll back

- Until `dmzctl host confirm`, the takeover timer restores the old network by itself.
- After the confirm there is no automatic way back: stop `dmzd` and the pair's services on both nodes, re-cable the old firewall, and keep its config until the pair has run for a few days. `/usr/lib/dmz/takeover-rollback.sh` restores NetworkManager on a node, only for an unconfirmed takeover.

## 7. Known limits for this site

- A hard failure of the active node takes 9 to 10 s to restore traffic; held connections beyond about 20 000 are not all preserved.
- One LAN zone only: several zones on an HA pair (R-HA-2, Q-HA-30) and the NAT policy per zone pair (Q-FW-13) are decided, not built. This topology does not need them.
- Reflection (a private2 client reaching a DNAT from the public address) is not provided (Q-FW-14): use split DNS.
- Signed packages are the owner's later work (Q-PKG-6).
