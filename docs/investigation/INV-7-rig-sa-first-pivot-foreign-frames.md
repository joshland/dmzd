# INV-7: frames from two other MACs reach the fake ISP at the first shared-WAN pivot of a rig SA run

- **Status:** open (not placed; no product defect shown)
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
