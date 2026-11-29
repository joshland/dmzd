---
id: Q-ALERT-3
title: "The FAT boot partition's \"not properly unmounted\" line appears after every clean reboot: should it stop counting as an unclean shutdown (AL-BOOT-5)?"
status: decided
raised: 2026-11-28
decided: 2026-11-28
decider: owner
blocks: []
spec: [docs/spec/alerts.md, docs/admin/ALERT-CATALOGUE.md]
related: [Q-ALERT-2]
superseded_by:
---

# Q-ALERT-3: The FAT boot partition's "not properly unmounted" line after every clean reboot

## Question

Q-ALERT-2 (decided) lists `FAT-fs ... not properly unmounted` as a sign of an unclean previous shutdown, so dmzd raises AL-BOOT-5 (warning) when the
line is in the boot. On every rig node the line appears after a clean `systemctl reboot`. AL-BOOT-5 then fires on every boot, so it says nothing, and
an unclean shutdown that really happened looks the same as a normal day. Should the FAT line on the boot partition stop raising AL-BOOT-5?

## Context

- Evidence (Loki, 2026-11-28/29): rig SA run 981 (sa-a, sa-b) and rig 1 run 983 (hosta, hostb). Each was a clean `systemctl reboot` from phase Z,
  and each node logged `FAT-fs (sda1): Volume was not properly unmounted. Some data may be corrupt. Please run fsck.` when `/boot` was mounted. The
  same boots logged no other sign of an unclean shutdown: phase Z's own scan (`Z.sysd.corrupt`) passed on all four nodes, with no journald files
  renamed, no filesystem recovery, and no stop timeouts.
- `/boot` is the EFI system partition (FAT) and holds systemd-boot's random seed. The boot loader refreshes that seed through the firmware's FAT driver
  on every boot, and systemd-boot-random-seed refreshes it again after the mount. The likeliest cause is the firmware's write leaving the volume's
  dirty flag set, or `/boot` not being unmounted at the end of the shutdown. This is not proven: the shutdown's last lines never reach Loki, and there
  is no SSH to the nodes to read the previous boot's journal.
- The same boots raise AL-BOOT-7 (the random seed is readable by every user). That finding is real, and its fix (`fmask=0077,dmask=0077` on `/boot`)
  is already in the alert text. It does not change the dirty flag.

## Options

- A. Keep it as decided. AL-BOOT-5 fires on every boot of every systemd-boot machine, and operators learn to ignore it, including when it is real.
- B. **The FAT line on the boot partition is a note (doctor and AL-BOOT-6's text), not AL-BOOT-5.** A FAT line on any other mount, and every other
  sign (journald, ext4, XFS, Btrfs, Kea, VRRP), still raises AL-BOOT-5. Cost: a real power cut that only dirtied `/boot` goes unnoticed, but a power
  cut also leaves journald's files renamed, which still raises it.
- C. Drop FAT from the check entirely. This is simpler than B, but it also loses a FAT data partition, which dmzd does not use today.

Whichever is chosen, finding the cause is a separate task (on the rig, once there is a way to read the previous boot's journal), so `/boot` can be
made to unmount cleanly if that is the cause.

## Recommendation

B. It keeps AL-BOOT-5 meaningful and loses nothing that the journald check does not also catch.

## Decision

Owner (2026-11-28), verbatim: "Q-ALERT-3: option be sounds reasonable."

Option B: the FAT "not properly unmounted" line for the boot partition (`/boot`) is a note in doctor and in AL-BOOT-6's text, not AL-BOOT-5. A FAT line
for any other mount, and every other sign of an unclean shutdown, still raises AL-BOOT-5.

## Actions

- [x] alerts.md R-ALERT-9 and the AL-BOOT-5 row in ALERT-CATALOGUE.md: the boot partition's FAT line is a note (2.0.28).
- [x] `internal/boothealth`: match the FAT line against the boot partition's device, report it as a note, and add a test that names R-ALERT-9 (2.0.28, `TestAnalyse_RALERT9_BootPartitionFATIsANote`).
- [x] Rig phase Z: record whether the FAT line follows each clean reboot, as information (tests/rig/sysdscan.py, `FAT_DIRTY`).
