# Examples: configuring dmzd

Arch Linux only. Every example is the two files of R-CFG-58: a `node.yml` (this node only: hostname, WAN, LAN, HA) and a `dmzd.yml` (the shared policy: firewall, DHCP pools and reservations), validated, merged, by `go test ./examples` (and so by the same validator `dmzctl validate` uses). Copy one, change the MAC addresses and the addresses, and apply it.
All of them are `schema_version: 2`, the standard. `schema_version: 1` is the legacy format: still read, and `dmzctl migrate upgrade FILE` changes its version line to 2.

| You want | Node file(s) | Shared `dmzd.yml` | With an HE IPv6 tunnel |
|---|---|---|---|
| one firewall | [standalone/node.yml](standalone/node.yml) | [standalone/dmzd.yml](standalone/dmzd.yml) | [node-he.yml](standalone/node-he.yml) with [dmzd-he.yml](standalone/dmzd-he.yml) |
| a home firewall: the ISP's DHCP, home, guest and IoT networks kept apart, reservations, port forwards, local names, DynDNS, WireGuard for phones | [home/node.yml](home/node.yml) | [home/dmzd.yml](home/dmzd.yml) | |
| two firewalls sharing a WAN address and a LAN gateway (VRRP) | [vip-ha/node-a.yml](vip-ha/node-a.yml), [node-b.yml](vip-ha/node-b.yml) | [vip-ha/dmzd.yml](vip-ha/dmzd.yml) | [node-a-he.yml](vip-ha/node-a-he.yml), [node-b-he.yml](vip-ha/node-b-he.yml) |
| two firewalls behind an ISP that allows one MAC and one DHCP address | [shared-ha/node-a.yml](shared-ha/node-a.yml), [node-b.yml](shared-ha/node-b.yml) | [shared-ha/dmzd.yml](shared-ha/dmzd.yml) | [node-a-he.yml](shared-ha/node-a-he.yml), [node-b-he.yml](shared-ha/node-b-he.yml) |
| two firewalls that both carry traffic, each its own slice of VIPs (provisional, R-SPLIT, Q-HA-48) | [split-ha/node-a.yml](split-ha/node-a.yml), [node-b.yml](split-ha/node-b.yml) | [split-ha/dmzd.yml](split-ha/dmzd.yml) | none |

## 1. Download

The source and the CI builds are on <https://git.ashbyte.com/Firewallers/dmzd> (the download site will move later).

    git clone https://git.ashbyte.com/Firewallers/dmzd.git          # these examples, the docs, the source

The packages are built by CI on the docker runner: open the repository's **Actions**, pick the latest `build-packages` run and download the artifact `dmzd-arch`. It holds
`dmzd-<version>-x86_64.pkg.tar.zst`, `dmzd-features-<version>-x86_64.pkg.tar.zst`, `terraform-provider-dmz-<version>-x86_64.pkg.tar.zst` and `SHA256SUMS`. To build them yourself on an Arch box:

    cd dmzd/packaging/arch && makepkg -s

## 2. Install

On each firewall, as root (see [../docs/install/INSTALL.md](../docs/install/INSTALL.md) for the whole story):

    sha256sum -c SHA256SUMS --ignore-missing
    pacman -U dmzd-*.pkg.tar.zst dmzd-features-*.pkg.tar.zst        # not terraform-provider-dmz: that one is for the workstation Terraform runs on
    dmzctl host check                                               # what is left to fix (NetworkManager, missing tools, docker)

`dmzd-features` brings Kea, dnsdist, Knot Resolver, keepalived and the rest. Install only `dmzd` and the apply installs just what your configuration needs.

## 3. Configure

Find the MAC address of every NIC: `ip -br link`. The `match: {mac: ...}` lines say which physical NIC is the WAN, the LAN and the HA link; dmzd renames them to `wan0`, `lan0` and `ha0`.
Then, on the firewall (the same for all three modes; for a pair do it on both nodes, with each node's own file):

    install -d /etc/dmz
    cp standalone/node.yml standalone/dmzd.yml /etc/dmz/            # a pair: the node's own file (node-a.yml or node-b.yml) as /etc/dmz/node.yml, and the same dmzd.yml on both
    $EDITOR /etc/dmz/node.yml /etc/dmz/dmzd.yml                     # node.yml: MACs, addresses, hostname; dmzd.yml: policy, DHCP
    dmzctl validate
    dmzctl host takeover                                            # first time on a box that runs NetworkManager: hands the interfaces over, rolls back by itself
    dmzctl host confirm                                             # within 10 minutes
    dmzctl apply                                                    # later changes: validate, then apply
    dmzctl status

If the box already has a working network and you want a starting point instead of a file from here, `dmzctl host adopt --write` drafts one from what the box has now.

### Standalone

One firewall: static WAN, one LAN with DHCP and DNS, two DHCP reservations and a port forward. Nothing else is needed. With the tunnel variant the WAN is DHCP and dmzd tells
the broker when the address changes.

### vip-ha

Two firewalls, three NICs each (WAN, LAN, and a cable between them for VRRP, state sync and the heartbeat). The master holds the WAN VIP `203.0.113.3` and the LAN VIP `10.20.0.1`; clients use the VIP
as their gateway and DNS server. Each node has its own addresses too (`.2` and `.4`, `10.20.0.2` and `.3`). The VIPs, `vrid`, the secret file and the firewall are the same on both.

    # on both nodes: the VRRP secret, the same file
    install -m 0600 /dev/null /etc/dmz/ha/vrrp.secret && openssl rand -hex 16 > /etc/dmz/ha/vrrp.secret      # on node A; copy the file to node B
    # node A: /etc/dmz/node.yml = vip-ha/node-a.yml     node B: /etc/dmz/node.yml = vip-ha/node-b.yml     both: /etc/dmz/dmzd.yml = vip-ha/dmzd.yml
    dmzctl apply          # on node B first (it becomes the standby), then on node A
    dmzctl ha status      # on either node: who is MASTER, the VIPs, conntrackd sync

The primary has `preempt: true`: it takes the VIPs back after it returns.

### split-ha (provisional)

Two firewalls that both carry traffic: each owns a slice of VIPs (its own LAN and WAN VIP and half of the DHCP range) and takes the other's slice when the other fails (R-SPLIT, Q-HA-48). Set up like vip-ha: the same `dmzd.yml` and the same `ha.slices` on both nodes, `role` and the own addresses differ. The design is not final: expect it to change.

### shared-ha

For an ISP device that lets exactly one MAC and one DHCP address through (a residential gateway, a cable modem). The WAN is a macvlan with one MAC (`ha.wan.mac`) that exists on the active node only;
whichever node is active holds the ISP's lease, and a failover moves the MAC and the lease. There is no WAN VIP. The nodes check each other over the HA cable and over the LAN (`peer_lan`), and an
optional witness on the LAN breaks ties.

    # on node A, then copy both files to node B (the same bytes):
    install -m 0600 /dev/null /etc/dmz/ha/vrrp.secret   && openssl rand -hex 16 > /etc/dmz/ha/vrrp.secret
    install -m 0600 /dev/null /etc/dmz/ha/sync.key && openssl rand -hex 32 > /etc/dmz/ha/sync.key
    dmzctl apply          # node B first, then node A
    dmzctl ha status

`takeback` decides when the primary takes the WAN back after it returns: `delay` (here 300 s), `manual` or `window`. Set `ha.wan.mac` to the MAC the ISP device already knows if you want the first lease to come from it.

## The HE tunnel (Hurricane Electric 6in4)

Create a tunnel at tunnelbroker.net and copy its values into `wan.ipv6.tunnel` (`server_ipv4`, `client_ipv6`, `server_ipv6`) and the routed /64 into `lan.ipv6.prefix`. The "update key" goes in a file of mode 0600:

    install -m 0600 /dev/null /etc/dmz/he/update.secret && $EDITOR /etc/dmz/he/update.secret

- **standalone:** works with a DHCP or a static WAN. With DHCP dmzd updates the tunnel's endpoint at the broker whenever the address changes.
- **vip-ha:** the tunnel ends on the WAN VIP, so it is up on the master only and moves with it. The WAN must be static (the tunnel's local address is the VIP). The LAN has a shared IPv6 gateway
  (`ha.vip.lan6`) and the router advertisements come from the master only. Put `he.secret` on both nodes.
- **shared-ha** (`schema_version: 2`): the WAN has no IPv6 address of its own; the tunnel carries the routed /64 for the LAN. The tunnel ends on the DHCP address the **active** node holds, so it is up on the
  active node only: networkd keeps it down, the VRRP notify chain brings it up after the WAN pivot, and a new lease tells the broker the new address at once (the 5-minute timer is the backstop). Because the
  address is DHCP, `tunnel.update` is required and `local_ipv4` must stay `auto`. The LAN has a shared IPv6 gateway (`ha.vip.lan6`); router advertisements come from the active node only.
  **The ISP device must pass IP protocol 41 from the broker (216.66.22.2 for HE) to that address**, so it has to be in IP passthrough or forward protocol 41 to the box. A `schema_version: 1` document keeps the old refusal
  (`wan.ipv6: not allowed with ha.wan.shared yet`); `go test ./examples` checks both.
  Only the first LAN zone can carry IPv6 under HA today: several LAN zones with HA are refused (R-VAL-393, a separate piece of work).

## Other things to try

The sections that only schema v2 has (admin overlay between the nodes, prefix delegation, IP and port ranges, the API, WebUI and metrics) are in [../docs/dev/design/overlay-api-v2.md](../docs/dev/design/overlay-api-v2.md) and [../docs/admin/OBSERVABILITY.md](../docs/admin/OBSERVABILITY.md).
The rig's own configurations, used by the test suites, are in [rig/](rig/).
