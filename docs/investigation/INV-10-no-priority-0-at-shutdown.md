# INV-10: a shared-WAN or VIP master sometimes shuts down without VRRP priority 0

- **Status:** open
- **First seen:** phase Z, hosta, check `Z.sysd.vrrp.priority0`: runs 922, 948 and 983 (November) and 1800 (rig-sa, 2.5.3); it passed in the other runs. Run 948 is explained: the line was sent and did not reach the disk
- **Promote to:** a bug report if a run shows a peer that was up and waited for the master-down timer, or keepalived's own log shows that it was killed before it sent priority 0

In run 1800 the journal kept keepalived's stop, with no "sent 0 priority" line, and the unit took 3.96 s to stop. The peer was held down on purpose in that part of the phase, so nothing waited
and no takeover time exists for it. Loki has no line of the unit either: the log shipper stops in the same second.

Effect if it is real: the peer takes over after the master-down timer instead of at once, on a planned reboot of the master.

## Next step

Phase Z saves `journalctl -b -1 -u keepalived` in full when this check fails (today it prints the verdict only). Split-ha is not affected: keepalived does not run there.
