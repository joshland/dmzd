<!-- Generated from internal/sysctl/catalogue.go by `go test ./internal/sysctl -run Generated -update`. Do not edit. -->

# sysctl keys (schema v2, Q-CFG-4)

Keys of the `sysctl` section of `gateway.yml`. Tunable keys go under `sysctl.tuning` (or, per interface, `sysctl.interfaces.<name>.ipv6`); critical keys are fixed by a requirement and only `sysctl.dangerous` overrides them, which raises a critical finding. See [the design](../dev/design/sysctl-schema.md).

| Key | Group | Type | Range | Default | Description | Requirement |
|---|---|---|---|---|---|---|
| `net.ipv4.ip_forward` | critical (dangerous only) | 0/1 | 0 or 1 | 1 | IPv4 forwarding: the gateway's job | R-NET-7 |
| `net.ipv4.conf.all.rp_filter` | critical (dangerous only) | enum | 0, 1, 2 | 1 | reverse-path filter (2 loose when bird is used) | R-BGP-7 |
| `net.ipv4.conf.default.rp_filter` | critical (dangerous only) | enum | 0, 1, 2 | 1 | reverse-path filter for new interfaces | R-BGP-7 |
| `net.ipv4.conf.all.accept_redirects` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | ICMP redirects are never accepted | R-NET-7 |
| `net.ipv4.conf.default.accept_redirects` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | ICMP redirects are never accepted (new interfaces) | R-NET-7 |
| `net.ipv4.conf.all.send_redirects` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | ICMP redirects are never sent | R-NET-7 |
| `net.ipv4.conf.all.accept_source_route` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | source-routed packets are dropped | R-NET-7 |
| `net.ipv6.conf.all.disable_ipv6` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | global IPv6 switch (1 when no zone has IPv6) | R-V6-2 |
| `net.ipv6.conf.default.disable_ipv6` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | IPv6 switch for new interfaces | R-V6-2 |
| `net.ipv6.conf.all.forwarding` | critical (dangerous only) | 0/1 | 0 or 1 | 1 | IPv6 forwarding | R-NET-7 |
| `net.ipv6.conf.default.accept_ra` | critical (dangerous only) | enum | 0, 1, 2 | 0 | no router advertisements on the LANs | R-NET-7 |
| `net.ipv6.conf.all.accept_redirects` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | ICMPv6 redirects are never accepted | R-NET-7 |
| `net.ipv6.conf.default.accept_redirects` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | ICMPv6 redirects are never accepted (new interfaces) | R-NET-7 |
| `net.netfilter.nf_conntrack_tcp_loose` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | mid-stream pickup (0 single node, 1 with HA) | R-HA-14 |
| `net.netfilter.nf_conntrack_tcp_be_liberal` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | out-of-window segments (1 with HA) | R-HA-14 |
| `net.ipv4.ip_nonlocal_bind` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | VIP binding (HA) | R-HA-14 |
| `net.ipv6.ip_nonlocal_bind` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | VIP binding (HA) | R-HA-14 |
| `net.ipv4.conf.<if>.arp_ignore` | critical (dangerous only) | integer | 0 to 8 | 0 | shared WAN port ARP handling | R-HA-14 |
| `net.ipv4.conf.<if>.arp_announce` | critical (dangerous only) | integer | 0 to 2 | 0 | shared WAN port ARP handling | R-HA-14 |
| `net.ipv4.conf.<if>.arp_filter` | critical (dangerous only) | 0/1 | 0 or 1 | 0 | shared WAN port ARP handling | R-HA-14 |
| `net.ipv4.icmp_echo_ignore_broadcasts` | tunable, warns | 0/1 | 0 or 1 | 1 | no answers to broadcast pings | R-NET-7 |
| `net.ipv4.tcp_syncookies` | tunable, warns | 0/1 | 0 or 1 | 1 | SYN cookies under flood | R-NET-7 |
| `net.ipv6.conf.all.use_tempaddr` | tunable, warns | enum | 0, 1, 2 | 0 | no temporary addresses on the gateway itself | R-NET-7 |
| `net.ipv6.conf.default.use_tempaddr` | tunable, warns | enum | 0, 1, 2 | 0 | no temporary addresses (new interfaces) | R-NET-7 |
| `net.netfilter.nf_conntrack_acct` | tunable, warns | 0/1 | 0 or 1 | 0 | conntrack accounting: driven by monitor.detail | R-LOG-8 |
| `net.netfilter.nf_conntrack_timestamp` | tunable, warns | 0/1 | 0 or 1 | 0 | conntrack timestamps: driven by monitor.detail | R-LOG-8 |
| `net.core.netdev_max_backlog` | tunable | integer | 1000 to 1000000 | 5000 | per-CPU input queue length | R-NET-7 |
| `net.core.netdev_budget` | tunable | integer | 300 to 10000 | 600 | packets per NAPI poll cycle | R-NET-7 |
| `net.core.netdev_budget_usecs` | tunable | integer | 2000 to 100000 | 8000 | microseconds per NAPI poll cycle | R-NET-7 |
| `net.netfilter.nf_conntrack_max` | tunable | integer | 1024 to 16777216 | 262144 | conntrack table size (performance.conntrack_max) | R-VAL-235 |
| `net.netfilter.nf_conntrack_tcp_timeout_established` | tunable | integer | 60 to 864000 | 432000 | seconds an established TCP flow is kept without traffic | R-NET-7 |
| `net.netfilter.nf_conntrack_udp_timeout` | tunable | integer | 5 to 3600 | 30 | seconds an unreplied UDP flow is kept | R-NET-7 |
| `net.netfilter.nf_conntrack_udp_timeout_stream` | tunable | integer | 5 to 3600 | 120 | seconds a bidirectional UDP flow is kept | R-NET-7 |
| `net.core.rmem_max` | tunable | integer | 212992 to 1073741824 | 212992 | maximum receive socket buffer in bytes | R-NET-7 |
| `net.core.wmem_max` | tunable | integer | 212992 to 1073741824 | 212992 | maximum send socket buffer in bytes | R-NET-7 |
| `net.ipv6.conf.<if>.disable_ipv6` (`interfaces.<name>.ipv6.disable`) | tunable per interface | 0/1 | 0 or 1 | 0 | IPv6 on this interface | Q-CFG-4 |
| `net.ipv6.conf.<if>.accept_ra` (`interfaces.<name>.ipv6.accept_ra`) | tunable per interface | enum | 0, 1, 2 | 0 | router advertisements on this interface (0 off, 1 on unless forwarding, 2 always) | Q-CFG-4 |
| `net.ipv6.conf.<if>.forwarding` (`interfaces.<name>.ipv6.forwarding`) | tunable per interface | 0/1 | 0 or 1 | 0 | IPv6 forwarding on this interface | Q-CFG-4 |
| `net.ipv6.conf.<if>.addr_gen_mode` (`interfaces.<name>.ipv6.addr_gen_mode`) | tunable per interface | integer | 0 to 3 | 0 | link-local address generation (0 EUI-64, 1 none, 2 stable-privacy, 3 random) | Q-CFG-4 |
