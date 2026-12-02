# INV-5: rig1-hostb lost systemd and came back with no /etc/dmz

- **Status:** open (owner: "take it as an unknown defect", 2026-12-02)
- **First seen:** 2026-12-02, rig-1 hostb, during phase P (perf), run 1117 (about 10:14 to 10:23 UTC)
- **Promote to:** a bug report once a cause is found

What was seen:

- After run 1117's perf phase, every phase on hostb failed `dut.deadman` with "Failed to connect to system scope bus via local transport: Connection refused"
  (runs 1117 to 1136). `systemctl daemon-reexec` did not recover it.
- On the console: "systemd-journald[295]: Failed to send WATCHDOG=1 notification message: Transport endpoint is not connected" (PID 1 gone or dead).
  After a hard reset the node had 3.8 GB RAM and 3.2 GB available, no swap use.
- The reboot printed "Failed to start Netfilter Tables": `/etc/systemd/system/nftables.service.d/dmz.conf` (dated Nov 9) was still there but
  `/etc/dmz/` did not exist at all, so `nft -f /etc/dmz/nftables.hold` failed. Nothing else of dmzd's was checked.

Not known: why PID 1 died (out of memory is a guess, and so is any one service: the owner suggests Alloy or something else; the journal of the previous boot was not read), and how `/etc/dmz` disappeared (a harness
restore of the base image, or a rollback that removed the directory and kept the drop-in).

To do when it recurs: `journalctl -b -1 | grep -iE "oom|killed process|segfault|systemd\[1\]"` before anything else, and `free -m` during phase P.
The harness now tries to repair a lost bus before arming the dead-man timer (suitelib, 2.0.58 line); it did not help in run 1136.
