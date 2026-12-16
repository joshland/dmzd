# Dependencies

Generated from [packaging/deps.tsv](../../packaging/deps.tsv) by `tools/gen-deps.py`; edit the table there. The package names are what the distribution calls
them; a name followed by `?` is not verified against the repository yet (`packaging/check-deps.sh` in the build containers says which names do not resolve).

dmzd itself is one static Go binary set (`dmzd`, `dmzctl`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`): no libc, no Python at run time.
What it needs on the box are the tools it runs and the daemons it configures. The apply engine installs the feature packages itself when the plan needs them
(R-APPLY-43), on Arch and Fedora (Q-FED-1); the other distributions are the decision Q-PKG-1. The packages below make a box ready before the first apply.

## Always needed

The plan installs these whatever the configuration (the sysctl and firewall renderers), and dmzctl and the apply engine call them.

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| systemd (units, systemctl, networkctl, journalctl) | `systemd` | `systemd` | `systemd` | `systemd` | `systemd` |  |
| systemd-networkd (the network daemon the takeover hands the interfaces to, Q-FED-4) | `systemd` | `systemd` | `systemd` | `systemd-networkd` | `systemd` | a package of its own on Fedora (installed by `dmzctl host takeover`, which upgrades systemd with it); part of systemd on Arch and, as far as known, elsewhere |
| ip, ss | `iproute2` | `iproute2` | `iproute2` | `iproute` | `iproute` |  |
| nft | `nftables` | `nftables` | `nftables` | `nftables` | `nftables` | the firewall: every rendered ruleset is loaded with it |
| wg (key generation, namespaces) | `wireguard-tools` | `wireguard-tools` | `wireguard-tools` | `wireguard-tools` | `wireguard-tools?` | EPEL on CentOS; the plan installs it whatever the config (sysctl renderer) |
| conntrack (conn list/top/kill, monitor) | `conntrack-tools` | `conntrack` | `conntrack` | `conntrack-tools` | `conntrack-tools` | the plan installs it whatever the config |
| ethtool (NIC tuning unit) | `ethtool` | `ethtool` | `ethtool` | `ethtool` | `ethtool` | the plan installs it whatever the config |
| sysctl | `procps-ng` | `procps` | `procps` | `procps-ng` | `procps-ng` |  |
| runuser, nsenter | `util-linux` | `util-linux` | `util-linux` | `util-linux` | `util-linux` |  |
| hostname (the host name in `host` and the takeover; the admin's own `hostname` on a stock Arch box, which lacks it) | `inetutils` | `hostname` | `hostname` | `hostname` | `hostname` | Arch has no hostname command without inetutils |
| chronyd, chronyc (the time service, R-TIME-3; the plan installs it for a schema 2 document) | `chrony` | `chrony` | `chrony` | `chrony` | `chrony` | the unit is chronyd.service on Arch and Fedora (an alias on Debian); the config is rendered at /etc/chrony.conf |
| bash-completion (loads the completion scripts every package installs, R-CLI-69; a stock Arch box lacks it, so Tab did nothing) | `bash-completion` | `bash-completion` | `bash-completion` | `bash-completion` | `bash-completion` |  |

## DHCP (`lan.dhcp.enabled`)

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| Kea DHCPv4 | `kea` | `kea-dhcp4-server` | `kea-dhcp4-server` | `kea` `kea-hooks` | `kea?` | unit name differs on Debian and Ubuntu (isc-kea-dhcp4-server.service); on Fedora the hook libraries (libdhcp_lease_cmds.so, libdhcp_run_script.so) are in kea-hooks |

## DNS (`lan.dns.enabled`)

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| openssl (the dnsdist console key) | `openssl` | `openssl` | `openssl` | `openssl` | `openssl` |  |
| dnsdist (the DNS front) | `dnsdist` | `dnsdist` | `dnsdist` | `dnsdist` | `dnsdist?` | EPEL on CentOS |
| Knot Resolver 6 (the resolver; kresctl) | `knot-resolver` | - | `knot-resolver6?` | - | `knot-resolver?` | needs version 6 (config.yaml, kresctl); where the distribution ships 5.x use the upstream repository pkg.labs.nic.cz/knot-resolver6; Fedora ships 5.7 (kresd@N, another configuration) and has no Knot Resolver in the dmzd path: dnsdist forwards to the upstream servers (R-DNS-31, Q-FED-3), so no Fedora package is required; Debian 13: none, dnsdist forwards (Q-PKG-9 2A, R-DNS-31) |

## High availability (`ha.enabled`)

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| keepalived (VRRP) | `keepalived` | `keepalived` | `keepalived` | `keepalived` | `keepalived` |  |
| conntrackd (state sync between the pair) | `conntrack-tools` | `conntrackd` | `conntrackd` | `conntrack-tools` | `conntrack-tools` |  |
| ping, arping (the guard, the notify scripts) | `iputils` | `iputils-ping` `iputils-arping` | `iputils-ping` `iputils-arping` | `iputils` | `iputils` |  |

## HA with IPv6 router advertisements

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| radvd (router advertisements with HA) | `radvd` | `radvd` | `radvd` | `radvd` | `radvd` |  |

## Single-IP HA (`ha.wan.shared`)

One WAN MAC and one DHCP address for the pair.

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| dhcpcd (the shared WAN address) | `dhcpcd` | `dhcpcd-base` | `dhcpcd-base?` | `dhcpcd` | `dhcpcd?` | EPEL on CentOS |

## Routing (`wan.mode: bird`, `lan.mode: bird`, a peer with `routing: bird`)

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| bird (BGP, OSPF; bird -p) | `bird` | `bird2` | `bird2?` | `bird` | `bird?` | EPEL on CentOS; Fedora's bird is BIRD 3 (3.x), Debian's bird2 is BIRD 2: the rendered bird.conf is validated with `bird -p` |

## VPN

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| traceroute (vpn trace; tracepath from iputils is the fallback) | `traceroute` | `traceroute` | `traceroute` | `traceroute` | `traceroute` | optional |

## Building dmzd

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| Go 1.27 or newer | `go` | - | - | - | - | the container images install the official tarball (the distributions ship older Go versions) |
| git, make | `git` `make` | `git` `make` | `git` `make` | `git` `make` | `git` `make` |  |

## Testing dmzd

Every test that needs these skips without them.

| Needed for | Arch | Debian | Ubuntu | Fedora | CentOS | Notes |
|---|---|---|---|---|---|---|
| python3 with PyYAML (the differential tests) | `python` `python-yaml` | `python3` `python3-yaml` | `python3` `python3-yaml` | `python3` `python3-pyyaml` | `python3` `python3-pyyaml` | optional: the tests skip without them |
| ansible-core (the apply-engine differential test) | `ansible-core` | `ansible-core` | `ansible-core` | `ansible-core` | `ansible-core` | optional (DMZ_DIFF_ANSIBLE=1) |

## Package sets

- **dmzd** (every package format): the *Always needed* tier.
- **dmzd-features**: a meta package that depends on dmzd and every feature tier except build and test (DHCP, DNS, HA, HA with IPv6, single-IP HA, routing, VPN tools).
  Install it for a box that may use any mode; install only dmzd and let the first apply add what the configuration needs.
- Build and test dependencies are for the containers and for developers, never for the installed package.
