# Install images: build plan (Arch, limine, snapper)

Status: **plan, not built** (owner request 2026-11-23). This document only records the ideas. It defines no requirement, and the bring-up freeze still applies: nothing here is built before M3 of [AUDIT-2026-11-21.md](AUDIT-2026-11-21.md). The current field-testing process stays as it is: install Arch by hand, install `dmzd-all`, run `dmzctl takeover` ([../install/FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md)). The request is logged in the frozen requests of [NEXT-RELEASE.md](NEXT-RELEASE.md). When the work starts, each part below becomes spec requirements (a new area) and decision records.

## 1. Goal

One published, signed image that takes a bare box to a running dmzd gateway in provisioning mode. No step needs a hand-typed Arch install:

1. **Arch base install**: a minimal Arch system (base, kernel, firmware, `dmzd-all` from the signed dmzd repository), with the package signatures trusted as in [../install/INSTALL-ARCH.md](../install/INSTALL-ARCH.md).
2. **The takeover runs on the hardware it is installed on**, automatically at first boot (decided, section 9): on the target box the fast takeover (`dmzctl takeover`, R-CLI-70, R-CLI-71) runs against the box's real NICs. Its refusals and rollback are unchanged (R-CLI-52), and it ends in provisioning mode (R-CLI-73).
3. **webbs and the installer login on startup**: the box comes up with webbs on the management address (R-WEB-65, R-WEB-59), the `installer` console login (R-SEC-44, R-SEC-46, the dialog R-WEB-60) and the MOTD that shows the codes and URL (R-CLI-74).
4. **Whole-system snapshots with snapper**, booted from **limine**, plus a recovery path at the console that ends in a completed restore. The restore is a chosen snapshot made the running system, rebooted and checked. Restoring only files is not enough.
5. **Built and tested in CI**, in the end on Proxmox (section 7).

## 2. Artefacts

| Artefact | Use | Built by |
|---|---|---|
| `dmzd-installer-<ver>-x86_64.iso` | USB stick or virtual CD; boots a live system that installs to the target disk | `mkarchiso` with a dmzd profile derived from `releng` |
| `dmzd-<ver>-x86_64.raw.zst` | `dd` onto an appliance disk or SSD | the same installer run unattended against a loop or virtual disk |
| `dmzd-<ver>-x86_64.qcow2` | Proxmox or KVM template (rig nodes, lab, CI) | converted from the raw image (`qemu-img convert`) |
| `SHA256SUMS`, signature, package list | verification and an SBOM-like record of every package and version in the image | release workflow, signed with the key model of [../ci/signing/](../ci/signing/README.md) |

arm64 is a later question. The static tarballs already build for it, but limine and the Arch base differ there (Arch Linux ARM).

## 3. Boot: limine

- **Why limine:** a small, fast boot loader. One configuration file (`limine.conf`), BIOS and UEFI from the same install, and hybrid ISO boot for the installer image.
- **Constraint:** limine reads only FAT (and ISO 9660) partitions. It cannot read Btrfs, so **the kernels and initramfs images live on the ESP**, not in the root filesystem. A snapper rollback of `/` therefore does not roll back the kernel by itself. The design has to keep one kernel and initramfs per bootable snapshot (or per kernel version a snapshot needs) on the ESP, and write limine entries for them.
- **Options for that** (decision needed when the work starts):
  - (a) The community tools `limine-snapper-sync` and `limine-mkinitcpio-hook`. They do what we need, but they come from the AUR or CachyOS repositories, not the Arch repositories. They would be a new external dependency in the image and need a [DEPS.md](DEPS.md)-style entry.
  - (b) A small dmzd-owned hook (pacman hook plus snapper plugin) that copies `vmlinuz-*` and the initramfs into `/boot/efi/dmz/<snapshot-id>/` and renders `limine.conf` from a typed list of snapshots. This follows the rule that rendered output comes from a typed model.
- **ESP size:** 2 GiB. Keeping several kernels and initramfs images (about 60 to 150 MB per set with fallback images) needs room. The hook prunes the ESP in step with snapper's cleanup.
- **Secure Boot**: later. limine supports enrolled config hashes, and `sbctl` signing fits. See [SECURITY-PLANS.md](SECURITY-PLANS.md).
- **Serial console:** every boot entry has `console=tty0 console=ttyS0,115200`, so an appliance with no screen and every Proxmox VM (CI drives it over serial) shows the boot menu, the recovery menu and the login.

## 4. Disk layout

GPT, one disk:

| Partition | Size | Filesystem | Content |
|---|---|---|---|
| ESP | 2 GiB | FAT32 | limine, kernels and initramfs per snapshot |
| root | rest | Btrfs | subvolumes below |
| (optional) swap | 0 by default | | zram instead |

Btrfs subvolumes:

| Subvolume | Mount | Snapshotted with `/`? | Why |
|---|---|---|---|
| `@` | `/` | yes, this is the snapshot | system, `/etc/dmz` (the configuration rolls back with the system) |
| `@snapshots` | `/.snapshots` | no | snapper's store |
| `@log` | `/var/log` | no | logs and the journal survive a rollback, so the reason for the rollback stays readable |
| `@pkg` | `/var/cache/pacman/pkg` | no | no point snapshotting downloads |
| `@dmz` | `/var/lib/dmz` | no: snapshotted by its own snapper config | decided, see below |
| `@home` | `/home` | no | admin keys and notes |

**Decided, `/var/lib/dmz`** (owner, 2026-11-23: "takeover should run on first boot, we should have snaper for the whole system but /var/lib/dmz should have snapshots and restore points of it's own.") `/var/lib/dmz` is its own subvolume, outside the snapshots of `/`, with **its own snapper config and dmzd's own restore points** (R-CLI-55). It holds the takeover snapshot and records, the provisioning state, the restore points and the operations journal, so a rollback of the system never erases the restore points or the record of *why* the box was rolled back. The consequence to design for: after a rollback of `/`, the state in `/var/lib/dmz` can be newer than the system. `dmzctl recover` (section 6) therefore offers to roll `/var/lib/dmz` back to its snapshot from the same point (snapshots of both configs taken at the same event share the userdata tag, section 5), and doctor reports a mismatch between the system's configuration and the state. The paths in [../spec/paths.md](../spec/paths.md) are checked when this is built.

Mount options: `compress=zstd:1,noatime`. `fstab` refers to filesystems by UUID only (the image is cloned onto many disks, so each install generates new filesystem UUIDs, a new machine-id and new ssh host keys at first boot).

## 5. Snapper: whole-system snapshots

- Two snapper configs (decided, section 4): `root` for the whole system (`/`) and `dmz` for `/var/lib/dmz`. At each event below both are snapshotted together, with the same `dmz=<event>` tag and an `event=<id>` that pairs them, so a recovery can roll both back to the same point or only one. Timeline snapshots are **off**: a firewall changes rarely, and snapshots taken by the clock bury the meaningful ones.
- **Snapshots at known points** (each with a description and a userdata tag `dmz=<event>`):

  | Event | Kind | Kept |
  |---|---|---|
  | end of image install (before first boot) | single, `factory` | always (the factory reset point) |
  | takeover confirmed (R-CLI-71) | single | last 3 |
  | provisioning ended, full configuration confirmed (R-CLI-73) | single, `baseline` | last 3 |
  | each confirmed `dmzctl apply` | single | last 10, number cleanup |
  | each pacman transaction | pre/post pair (`snap-pac`) | last 10 pairs |
  | `dmzctl snapshot create` by the admin | single | until removed |

  These sit alongside dmzd's own restore points (R-CLI-55, configuration only, quick, kept in `/var/lib/dmz`) and do not replace them: three layers, the whole system (`root`), dmzd's state (`dmz`) and the configuration (restore points). A snapper snapshot covers packages, kernel, sysctl, units and everything else the takeover or an upgrade touched.
- **Secrets:** a snapshot contains `/etc/dmz` secrets. `/.snapshots` is 0700 root. Snapshots are never exported off the box by these tools (`dmzctl backup` stays the export path, and it never copies secrets, R-CLI-55).
- **HA:** a rolled-back node of a pair can come back with an older configuration than its peer. The recovery path (below) has to state what happens then. The likely rule: a node booted from a snapshot comes up as standby and not in charge until an admin confirms, and doctor reports the configuration difference against the peer.

## 6. Recovery at the console

The aim is a **completed recovery**: an admin at the console (or on the serial line) gets from "the box is broken" to "the box runs a known-good snapshot, verified" without a rescue USB stick.

1. **Boot menu** (limine): the default entry, then a submenu *Snapshots* with one entry per bootable snapshot (newest first, with date, event and dmzd version), then *Recovery console* and *Factory reset*.
2. **Booting a snapshot** boots it read-only with an overlay (the initramfs hook mounts a tmpfs overlay over the snapshot, as grub-btrfs's overlayfs hook does), so the admin can try it without changing anything. The MOTD says `booted from snapshot N (read-only trial)`.
3. **Safe network state while recovering**: an entry with `dmz.recovery=1` on the kernel command line makes dmzd start in the hold ruleset only. That means ssh on the management side, no forwarding and no HA participation. The box is then safe to work on even when the snapshot's configuration is the problem. (This is a new daemon behaviour and needs a requirement and a decision.)
4. **Making it permanent**: from the trial boot, `dmzctl recover --to N` (a wrapper over `snapper rollback N`, the ESP kernel sync and `limine.conf`) creates the new default subvolume. It records a journal entry with the reason, reboots, and after the reboot runs `dmzctl doctor`. It prints `recovery complete` only when doctor and the post-boot checks pass, and otherwise names what failed.
5. **Recovery console** entry: boots the current system to a root shell on the console behind a password (the `rescue.target` model, with the root password required). It never autologins: physical console access is not authentication.
6. **Factory reset**: rolls back to `factory` and wipes `/var/lib/dmz`. The box comes up as if newly installed, with the takeover at first boot.

## 7. Build pipeline and CI

**Local first** (as the KVM bed rule of CLAUDE.md asks):

- `make image` builds the ISO with `mkarchiso` in a privileged container or a throwaway VM. The rest of the build does not need root on the dev machine.
- `tests/vm/` gains an `image` scenario: boot the ISO in QEMU (OVMF and SeaBIOS), install to a virtual disk with 3 NICs, reboot, and check over serial. The checks: the takeover ran, provisioning is on, webbs answers on the management address, the `installer` login shows the dialog, a snapshot was taken, and a rollback to `factory` completes.

**Reproducible inputs:** each build pins the Arch Linux Archive date (`https://archive.archlinux.org/repos/YYYY/MM/DD/`) and the dmzd package version. The package list goes in the release with the image, so the same image can be rebuilt and checked.

**Proxmox CI (later):**

- A Forgejo workflow dispatched by hand (like the rig runs) calls the Proxmox API. The token goes in `credentials/`, never in the repository. The workflow creates a VM from the built qcow2 or boots the ISO, drives it over the serial socket, runs the same checks as the local scenario, and destroys the VM.
- Matrix: UEFI and BIOS; virtio and e1000 NICs; 2, 3 and 4 NICs; one HA pair (two VMs) for the pair rules of section 5.
- A rollback test: break the configuration on purpose, boot the previous snapshot, run `dmzctl recover`, and check that `recovery complete` is printed.
- Its own concurrency group. It never shares one with rig-1 or rig-2.
- Release tier: the image becomes an artefact of the release workflow ([../ci/RELEASE-PIPELINE.md](../ci/RELEASE-PIPELINE.md)) only once the Proxmox job is green on the same commit.

## 8. Phases (after M3)

| Phase | Content | Done when |
|---|---|---|
| I-0 | this plan; decisions raised for the open questions below | records on master |
| I-1 | `mkarchiso` profile, ISO boots, unattended Arch base install with `dmzd-all` | local VM boots the installed disk |
| I-2 | Btrfs layout, limine, ESP kernel sync, snapper with the event snapshots | snapshot boot from the limine menu works in the VM |
| I-3 | first-boot takeover and provisioning on the installed hardware | VM scenario green; one real box |
| I-4 | recovery: trial boot, `dmz.recovery=1`, `dmzctl recover`, factory reset | rollback scenario green |
| I-5 | Proxmox CI job | green on the matrix |
| I-6 | signed image in the release | owner publishes |

## 9. Open questions for the owner (to become decision records)

1. ~~First boot: automatic takeover or a prompted one?~~ **Decided** (owner, 2026-11-23: "takeover should run on first boot, we should have snaper for the whole system but /var/lib/dmz should have snapshots and restore points of it's own.") The takeover runs automatically at first boot. A box whose default route is not on the WAN NIC is refused by the takeover's own checks and left at the installer login with the reason on the MOTD.
2. Is the installer ISO interactive (disk choice, hostname, management address) or fully unattended with one confirm screen?
3. The ESP kernel sync: the community tools (section 3a) or a dmzd-owned hook (3b)?
4. ~~`/var/lib/dmz` inside or outside the snapshot?~~ **Decided**, same words: its own subvolume with its own snapshots and restore points (section 4).
5. The recovery network state `dmz.recovery=1`: hold ruleset only, or the snapshot's own configuration?
6. Where images are published (the Forgejo release, the package repository host, both) and how long old images are kept.
