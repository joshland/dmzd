# Quickstart

For a first field unit (a single box), follow [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md); this page is background.

Three paths, from small to large. All of them assume Arch Linux with working networking and SSH, and a console (or a second SSH session) for the takeover.
The long form of each step is in [INSTALL.md](INSTALL.md), [BOOTSTRAP.md](BOOTSTRAP.md) and [HA-SETUP.md](HA-SETUP.md).

| You want | Go to |
|---|---|
| One firewall, in about 15 minutes | [1. One firewall](#1-one-firewall) |
| Two boxes, VRRP failover | [2. An HA pair](#2-an-ha-pair) |
| An HA pair that finds and pins its peer over IPv6 link-local | [3. An HA pair over link-local](#3-an-ha-pair-over-ipv6-link-local) |

## Before you start

- A box with **two NICs** (WAN and LAN). An HA pair needs a **third NIC per box, or a VLAN**, that carries only the link between the two nodes.
- Know which NIC is which: `ip -br link` shows the MAC addresses. dmzd matches interfaces by MAC and renames them (`wan0`, `lan0`, `ha0`).
- Docker, NetworkManager and netctl are in the way: `dmzctl host check` lists them, `dmzctl host takeover` handles NetworkManager.
- Keep the console open. The takeover arms a rollback timer (10 minutes); if you cannot reach the box afterwards, it goes back by itself.

## 1. One firewall

    # install (packages: docs/install/INSTALL.md, section 1)
    pacman -U dmzd-*.pkg.tar.zst dmzd-features-*.pkg.tar.zst

    # let dmzd read the box and draft a config
    dmzctl host check
    dmzctl bootstrap --dry-run          # the plan, nothing is written
    dmzctl bootstrap                    # first run: writes /etc/dmz/node.yml and dmzd.yml and stops

Edit the pair ([TWO-FILES.md](TWO-FILES.md)): `node.yml` for what is true of this box (host name, `wan`, `lan`, `ha`), `dmzd.yml` for the rest (`dmzctl edit node` and `dmzctl edit`). The smallest useful configuration (a static WAN, a flat LAN with DHCP and DNS) is shown below as one document, the legacy one-file form, which `dmzctl validate` still reads; the `hostname`, `wan` and `lan` keys go in `node.yml`, except the zone's `dhcp`, which goes in `dmzd.yml` as `zones: {lan0: {dhcp: ...}}` because both nodes of a pair serve the same pool (R-CFG-62); the `firewall` key goes in `dmzd.yml` too. Every file is `schema_version: 2`:

    schema_version: 2
    hostname: fw-a
    wan:
      match: {mac: "aa:bb:cc:dd:ee:01"}
      name: wan0
      mode: gateway
      address: 203.0.113.2/29        # or: dhcp
      gateway: 203.0.113.1
      dns: [9.9.9.9, 149.112.112.112]
    lan:
      match: {mac: "aa:bb:cc:dd:ee:02"}
      name: lan0
      mode: flat
      address: 10.10.0.1/24
      dhcp: {enabled: true, range: 10.10.0.100 - 10.10.0.253}
      dns: {enabled: true}
    firewall:
      lan_to_wan: allow
      wan_to_local: [icmp]
      lan_to_local: [ssh, dhcp, dns, icmp]

More examples: `reference/examples/` (VLANs, IPv6, VPN, 6in4, HA). Then:

    dmzctl validate
    dmzctl apply --check                # what would change
    dmzctl bootstrap                    # takes over the interfaces, applies
    dmzctl host confirm                 # within 10 minutes, once you can still reach the box
    systemctl enable --now dmzd
    dmzctl status

If you do not confirm, the box rolls back to NetworkManager. `dmzctl bootstrap` a third time says `nothing to do`.

Useful next: `dmzctl doctor` (baseline checks), `dmzctl conn top`, `dmzctl fw counters`, and the `sysctl:` section ([SYSCTL-KEYS.md](../admin/SYSCTL-KEYS.md)) for tuning.

## 2. An HA pair

Two boxes, each with WAN, LAN and an HA link (a direct cable or a dedicated VLAN: the VRRP password and the connection table cross it).

1. Write both configs from [HA-SETUP.md](HA-SETUP.md) (the example pairs are in `examples/vip-ha/` and `examples/shared-ha/`). They share `vrid` and the VIPs; `ha.role`, the real addresses and `ha.interface.address` / `ha.peer` are mirrored. `dmzctl validate` on each.
2. **Primary:**

        dmzctl bootstrap
        dmzctl host confirm

   It creates the VRRP secret, takes over, applies, and prints a **pairing token** (valid 30 minutes). No secret is in the token.
3. **Secondary:**

        dmzctl bootstrap --join dmzpair1.…
        dmzctl host confirm

   `--join` connects to the primary over SSH (host key pinned from the token), copies the secret and tunnel keys, and checks that the two nodes agree.
4. Check the pair, on either node:

        dmzctl ha status
        dmzctl doctor

5. Practise a failover before you need one: `dmzctl ha failover` on the primary, watch the peer take over, then `dmzctl ha takeback` or let the takeback timer run.

With a residential ISP that gives one DHCP address to one MAC, use `ha.wan.shared: true` ([HA-SETUP.md](HA-SETUP.md), `reference/examples/gateway-ha-shared-wan.yml`).

## 3. An HA pair over IPv6 link-local

Optional mode ([Q-HA-9](../decision/Q-HA-9.md)). The nodes find each other with signed IPv6 link-local hellos on the HA link and on any LAN you list, so heartbeats keep working on every listed interface whatever else is configured, without touching routing. It needs `ha.wan.shared: true` (the sync key signs the hellos). keepalived still carries VRRP over IPv4, so `ha.interface.address` and `ha.peer` stay.

Add to **both** configs:

    ha:
      link:
        kind: dedicated                 # dedicated NIC, or vlan
        heartbeat_interfaces: [lan0]    # optional: more interfaces that carry heartbeats

Then, in order:

1. The two nodes **must not share a machine-id** (a cloned image does): `rm /etc/machine-id && systemd-machine-id-setup` on the clone. `bootstrap --join` refuses otherwise.
2. `dmzctl bootstrap` on the primary, `dmzctl bootstrap --join …` on the secondary as in section 2. The `linkpair` step runs `dmzctl ha pair` for you.
3. **Compare and confirm.** Both consoles show the peer's key fingerprint and a six-digit code (for example `375 350`). The codes must be identical; confirm on both with `y`. A wrong neighbour on the link shows a different code. The result is stored as the pin (`/var/lib/dmz/ha/peer.json`).
   To pre-seed instead, put the peer's public key in `ha.peer_key` (`dmzctl ha pair --show-key` prints a node's key).
4. `dmzctl ha status` now shows one `ll path` line per interface, with the pin state: `unpinned`, `pinned` or `mismatch`.

If a peer's key changes after pinning, the path goes down, the guard logs `SECURITY:` and nothing key-bearing is allowed until you re-pair (`dmzctl ha pair` again; every pairing is logged to `/var/lib/dmz/ha/pair.log`).

Once the pair is pinned, an apply also builds the overlay `wgha0` over link-local (a WireGuard tunnel on the HA link with a fixed inner ULA, for daemons that cannot use link-local; design: [design/ha-linklocal.md](../dev/design/ha-linklocal.md)). It is proved on the rig (phase L, check L8: handshake and ping across the inner ULA).

## When something is wrong

| Symptom | Look at |
|---|---|
| Cannot reach the box after the takeover | wait for the rollback (10 minutes), or run `/usr/lib/dmz/takeover-rollback.sh` on the console |
| `validate` fails | the message names the key and the requirement id; the examples in `reference/examples/` are known good |
| Both nodes claim MASTER | the HA link is cut or filtered: `dmzctl ha status`, `dmzctl doctor`, [HA-SETUP.md](HA-SETUP.md) "Common mistakes" |
| `ll path … DOWN (no link-local address)` | IPv6 is off on that interface, or the interface just came up (DAD takes a few seconds): `ip -6 addr show dev <if>` |
| `bootstrap --join` refuses on machine-id | the two nodes are clones: regenerate `/etc/machine-id` on one |

Further reading: [KEY-ROTATION.md](../admin/KEY-ROTATION.md), [OBSERVABILITY.md](../admin/OBSERVABILITY.md), [ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md).
