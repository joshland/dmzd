# report-30: IPv6 endpoint networks cannot be routed through the VPN namespace (IPv4 next hop on an IPv6 route); Phase M harness faults

- **Status:** fixed (rig proof pending)
- **Found:** 2026-11-20, rig run 664 (1.40.50, rig-mesh-suite phase M, first run of the IPv6 blocks): M.peer.s2s-* FAIL on hosta, hostb, sa-a, sa-b; M.v6assign.ra.*, M.v6s2s.allowed.{hostb,sa-b}, M.v6route.reapply.{sa-a,sa-b} FAIL.
- **Area:** vpnrun, render/vpn.go (product); tests/rig/suite_m.py (harness)
- **Requirements:** R-VPN-32, R-VPN-9, R-HA-9, R-V6-13
- **Severity:** medium: a site peer with an IPv6 `remote_prefixes` entry made `dmz-vpn@<ns>.service` fail on reload.

## Root causes

1. Product bug (R-VPN-32). Journal on rig1-hosta: `dmz-vpn: ip -n remote -6 route replace default via inet 10.99.255.1 dev host0 failed (2): Error: IPv6 does not support RTA_VIA attribute.` The first IPv4-only site add passes; the add that brings an IPv6 prefix makes `dmz-vpn reload` fail. The same run shows systemd-networkd refusing the host end's route: `20-dmz-vh-remote.network:30: IPv4 gateway is configured for IPv6 route. Ignoring [Route] section.` The spec said "default via inet <host_ip>"; the kernel takes RTA_VIA only on IPv4 routes. M.v6s2s.ping passed anyway, most likely over the HE tunnel rather than the site tunnel (not proven).
2. Consequence of 1 (M.v6route.reapply on sa-a, sa-b): not an idempotency bug. The failed `vpn site add` apply aborted at the vpn handler on the first (IPv6) add, before the ha component's files; notify.sh (which lists the site namespace) was left for the next apply. hosta/hostb had a clean IPv4 first add, so installed it then. The existing M.C2 second-apply check passed on sa-a before the peers.
3. Harness bug: M.v6assign.ra read the LAN .network file, but with `ha:` radvd advertises (render/network.go sendRA is off with HA, render/radvd.go); every V6 node is HA.
4. Harness bug: M.v6s2s.allowed ran on the standbys; site peers are configured on MASTER only (R-HA-9, Q-HA-6), so AllowedIPs is empty there.

## Fix and tests

Fixed link-local next hops: host end `fe80::1`, namespace end `fe80::2`, only when the namespace has an IPv6 endpoint network (IPv4-only files unchanged, goldens untouched). Namespace: `-6 default via fe80::1`; host: static `Address=fe80::1/64` and `Gateway=fe80::2` for IPv6 routes. Tests: TestUp_RVPN32_IPv6DefaultViaLinkLocal, TestVPN_RVPN32_IPv6NextHopLinkLocal, test_radvd_prefix. Harness: radvd.conf check, standby skip. Not proven: a rig run (M.peer.*, M.v6s2s.ping over the site tunnel, reapply changed=0 on sa-a/sa-b).
