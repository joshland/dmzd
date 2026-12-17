# Investigations

Open field symptoms that are not yet a defect: seen, not understood, with too little evidence to fix. Owner (2026-11-30): "We might make a
docs/investigation folder with open investigations. Then we can gather evidence as we get users." It replaces the *Incomplete evidence* section of
[../dev/NEXT-RELEASE.md](../dev/NEXT-RELEASE.md) (owner, 2026-11-29: "Just log it under "incomplete evidence" somewhere with what we're looking for in
the future.  If we find more evidence, we'll promote it to an investigation.").

One file per symptom, `INV-<n>-<short-name>.md`, numbered in the order seen. Each says: **Status** (`watching`: evidence too thin to work on;
`open`: being worked; `promoted to report-NN`; `closed: <why>`), **First seen**, every **sighting** (date, kind of node, version, what was seen), the
**leading guesses** with what would confirm or rule out each, the **evidence wanted** (commands to run, what to capture, when), and **Promote to**.

- A new sighting is a row added to the file, never a new file. A sighting on a node that does not run dmzd is still recorded, marked so: it tells
  the distro's behaviour from dmzd's.
- When the evidence names a cause in dmzd, the investigation becomes a bug report (`bug_reports/report-NN.md`) and its status says which; a spec
  gap becomes a decision record instead. When the cause is outside dmzd, or the symptom is not seen again for long enough, it is closed with the reason.
- The repository is public: no domains, addresses, user names or exported configs of field units. Name a field node by its role (the primary of the
  field pair), and keep raw captures out of the repository.

| Id | Symptom | Status |
|---|---|---|
| [INV-1](INV-1-boot-wait-online.md) | `systemd-networkd-wait-online` runs its full 120 s at boot and fails | watching |
| [INV-2](INV-2-update-units-fail-at-boot.md) | `dmz-ddns-update` and `dmz-he-update` fail once at boot | watching |
| [INV-3](INV-3-ipv6-stall-after-reboot.md) | IPv6 through the LAN stalls for a minute or two after a reboot | open |
| [INV-4](INV-4-failover-loses-oldest-sessions.md) | A controlled failover drops the oldest long-lived sessions | promoted to report-81 |
| [INV-5](INV-5-rig1-hostb-hang-and-missing-hold.md) | rig1-hostb lost systemd during the perf phase and came back with no /etc/dmz | open |
| [INV-6](INV-6-field-wan-outages-2026-12-02.md) | two 5-minute WAN outages overnight on the field pair; wan check failed, no alert fired | open |
| [INV-7](INV-7-rig-sa-first-pivot-foreign-frames.md) | frames from two other MACs reach the fake ISP at the first shared-WAN pivot of a rig SA run | closed: third hosts' multicast, harness |
| [INV-8](INV-8-rig1-stress-http-loss-without-failover.md) | HTTP through the vip-ha pair loses about 0.7 % of new connections with no failover | promoted to report-136 |
| [INV-9](INV-9-deb-a-runner-connection-lost-after-takeover.md) | An established connection of the node itself stalls for 15 minutes after a takeover that follows a rollback (rig-deb-a run 1749) | open |
| [INV-10](INV-10-no-priority-0-at-shutdown.md) | A shared-WAN or VIP master sometimes shuts down without VRRP priority 0 | open |
