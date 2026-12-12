# INV-7: frames from two other MACs reach the fake ISP at the first shared-WAN pivot of a rig SA run

- **Status:** closed 2026-12-12: third hosts' multicast on the shared segment counted by the harness; not the pair, not dmzd
- **First seen:** rig SA run 1636 (2.1.85), check W.SW4.soft.one-mac; run 1628 (2.1.83) L.L6.hard.one-mac and W.SW12.one-mac look the same
- **Promote to:** a bug report if a MAC turns out to be a node's NIC sending about the WAN subnet

At the run's first pivot the fixture's first-MAC lock (tests/rig/ispfix.py, `table netdev isp`) dropped 8 frames concerning 100.64.77.0/24 from
`bc:24:11:39:69:b4` (1) and `bc:24:11:87:f1:03` (7), both Proxmox MACs; every later pivot of the run added none, and W.SW12, which counts frames
from the nodes' physical NICs, saw none. The shared MAC carried every exchange (holder, route, DHCP, GARP checks passed).

## Next

- Map the two MACs (each node's `ip -br link`, rig-sa-cli and rig-sa-isp) at the start of the next rig SA run; the harness now prints the
  dropped frames per MAC in every one-mac check.
- If one is a node's underlay: what it sent (the sniffer timeline in ispfix keeps ARP kinds) and whether it is before the first pivot's
  sysctls (arp_ignore/arp_announce) are in place.

## Cause (2026-12-12, run 1656, 2.1.87)

Run 1656 dropped frames from the same two MACs at every pivot. ispfix's categories show what they sent: IPv4 multicast (`mc4`) and IPv6
(`ip6`) only, nothing about 100.64.77.0/24 (no ARP, DHCP or IP for the subnet). The nodes' physical NICs in the same run are
`bc:24:11:d2:fc:04` and `bc:24:11:01:bd:85` (W.*.arp-who), not those two: they are other hosts on the shared Proxmox segment. The guard rule
drops every marked frame from a MAC that is not the locked one, multicast included, and the one-mac checks judged that whole count.
`isp_verdict` now counts a drop against the pair only from a MAC that sent the subnet something or is a node's NIC (`drops`; the full count
stays as `drops_all`), test `test_third_hosts_multicast_dropped_by_the_guard_is_not_the_pairs_run_1656`.
