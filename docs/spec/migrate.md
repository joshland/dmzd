# The OPNsense migrator (R-MIG)

`dmzctl migrate opnsense --in config.xml [--out DIR] [--mac DEV=MAC]... [--node a|b]` reads an OPNsense backup and writes `gateway.yml` (schema v2, Q-CFG-5) and
`migration-report.md`. Exit 0 when the file validates, 1 when it still needs edits. Code: `internal/migrate/opnsense`, `internal/ctl/migrate`. The decision is
[Q-MIG-2](../decision/Q-MIG-2.md); the design notes and what is not migrated are in [../design/opnsense-migrator.md](../design/opnsense-migrator.md).

**R-MIG-1** (built; TestMigrateOPNsense_RMIG1_WritesFilesAndExitCode, TestConvert_RMIG1_PairValidates) The migrator shall be offline and read-only: the backup is read, nothing on the host is touched; the output is run through the `dmzctl validate` validator and its errors go in the report.

**R-MIG-2** (built; TestConvert_RMIG2_NoSecretIsCopied) No secret shall be copied: CARP, sync, broker and VPN passwords, keys and certificates never reach the YAML or the report. The YAML names `*_file` paths instead.

**R-MIG-3** (built; TestConvert_RMIG3_MissingMACIsAPlaceholderThatFailsValidation) A MAC is not in a backup. `--mac DEV=MAC` supplies it (`ix0`, `vtnet1`, `ha0`); a missing one is written as `FILL-IN-MAC-OF-<dev>`, which fails validation.

**R-MIG-4** (built; TestConvert_RMIG6_PortForwardsSourceAndRanges, TestConvert_RMIG6_OutboundNAT) Nothing shall be guessed: only what has an exact v1 meaning is written; everything else is in the report as *not migrated* with the reason.

**R-MIG-5** (built; TestConvert_ZonesFromDescriptionsAndSeveralLANs) Interfaces: `wan` and the interfaces with a static IPv4 address become the WAN and LAN zones (loopbacks, tunnels and address-less ones are reported); VLANs become `links`; the WAN gateway is looked up by name in the OPNsense gateways.

**R-MIG-6** (built; TestConvert_RMIG6_PortForwards, TestConvert_RMIG6_PortForwardsSourceAndRanges, TestConvert_RMIG6_OutboundNAT, TestConvert_RMIG6_RoutedTargetAndLANGate) Rules: an enabled "LAN to any" pass rule gives `lan_to_wan: allow`, else `deny`. Destination NAT becomes `port_forwards` only for TCP/UDP to one IPv4 target on a directly attached LAN or behind a mapped route (R-MIG-10), on a WAN address, with ports, port ranges or port aliases (a range only to the same range), from any source or from a source network, host or alias (`from`: every entry of an alias, as CIDRs; a negated source or destination is listed). Outbound NAT becomes `snat`: an IPv4 source (host, CIDR or alias; one entry, one rule) leaving one IPv4 WAN address, to any destination or one destination network (`to`). A static-port rule becomes `static_ports` (with `ports` from its source port list when it names ports; without ports only for one host source; a named destination port is listed, since SNAT cannot match it). A rule that uses the interface address is not written. Other filter rules are listed, never translated.

**R-MIG-7** (built, gap; no test: no fixture has a gif interface, and TestConvert_RealExports runs only when real exports are present) A `gif` interface on the WAN becomes the HE 6in4 tunnel; the broker id and login are not in the backup (placeholders on a DHCP WAN).

**R-MIG-8** (built; TestConvert_RMIG8_NodeOverridesRole) CARP virtual IPs on the WAN and first LAN become `ha.vip`; the HA link, the secret and the peer's addresses are for the admin. `--node` sets the role (default: advskew 0 is primary).

**R-MIG-9** (built; TestConvert_DNSOverridesMergeAndRefuseBadNames) DHCP (ISC ranges and static maps, Kea subnets and reservations) and Unbound host overrides are migrated; duplicate names merge, invalid names are reported.

**R-MIG-10** (built; TestConvert_RMIG10_StaticRoutes) Static routes: an enabled OPNsense route becomes `routes:` (`to` the network, `via` the gateway's address or the address of a gateway named in Gateways, `name` the description). It is mapped only when the next hop is inside a LAN zone the migrator wrote and the route passes the validator's checks (it does not overlap a zone, the WAN network or another route, and the next hop is not this node's address). A disabled route is left out; the others are listed with the reason.
