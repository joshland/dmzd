# report-38: phase Z (run 685): Kea and keepalived start 120 s late after every boot (systemd-networkd-wait-online times out); `converged` milestone unreachable on a rig node

- **Status:** harness defect fixed (converged), product finding open until the next Z run names the link
- **Found:** 2026-11-20, rig run 685 (1.40.57, phase Z, he off), hostb (B1) and hosta (B2)
- **Area:** boot ordering (product or rig NIC), tests/rig/suite_r.py
- **Requirements:** R-HA-33, R-SW-7 (Z.B2.master-after-guard), docs/PLAN.md:113 ("systemd-networkd-wait-online not failing the boot": planned, no requirement, no test)

## Evidence
- Z.B2.master-after-guard FAIL: hosta VRRP MASTER 123.7 s after the guard started (limit 16.6 s). hosta's own milestones: probe 10.4 s, nft_hold 16.2, guard 17.2, paired 18.1, then **kea 136.9, keepalived 137.2**, ready 138.6, vrrp_master 140.9.
- Loki, rig1-hosta 01:43:29: `systemd-networkd-wait-online.service: Timeout occurred while waiting for network connectivity` ... `Failed to start Wait for Network to be Online`, then in the same second Kea, keepalived, dnsdist, Knot start (all After=network-online.target). hostb the same at 01:32:19 (134.3 s to Kea).
- The networkd journal shows links ens18 (dmz-wan), ens19 (dmz-lan), ens20 (dmz-ha), wgha0 (27-dmz-wgha) and ens21 (the rig's own 20-ethernet.network, DHCP). Which link never reached "configured" is not in the logs; candidates: ens21 (a generic DHCP link with no server: a rig artifact) or wgha0 (the HA overlay with the peer dark/just starting: a product cause).
- Z.B1.milestones / Z.B2.milestones FAIL "missing converged": a rig node runs no dmzd daemon, `dmzctl converged` says "the daemon is not running", so the milestone could never be reached (while wait_pair already treats it as unknown).

## Change
- Harness: the converged milestone counts "daemon is not running" as reached (CONVERGED_CMD; TestMilestones converged test). Each Z verify prints `networkctl list`, the wait-online journal and which links are not configured (case.network-online; network_online_note, tested).
- Product: not changed. If the blocker is wgha0 or another dmzd-managed link, dmzd needs a drop-in for systemd-networkd-wait-online (listing only its own links, short timeout) or HA services ordered after network.target; if it is ens21 the rig's NIC needs `RequiredForOnline=no`. The next Z run decides.
