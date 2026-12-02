# Install images: build plan (Arch)

Status: **plan, not built**. Revised 2026-11-30 into an executable initial plan after the owner's request ("make an initial plan to build Arch install images which include dmzd"). First written 2026-11-23 during the bring-up freeze. The freeze ended with M3 (CLAUDE.md, 2026-11-25), so this work may now start; it is still a plan: no requirement is defined here, and each part becomes spec requirements (a new area) and decision records when it is built. The field process stays as it is until an image exists: install Arch by hand, install `dmzd-all`, run `dmzctl takeover` ([../install/FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md)).

**What changed since the freeze.** (1) The freeze is over. (2) The plan is split in two phases: **phase 1 (sections 1 to 7)** is the smallest image that is useful: an archiso live and installer ISO and a qcow2 disk image, with `dmzd-all` in them, a first-boot takeover and webbs. **Phase 2 (the annex)** keeps the earlier full-system design: archinstall generator, Btrfs, limine, snapper, recovery at the console. (3) The packages, the registry, the signing flow and `dmzd-all` exist now ([../ci/RELEASING.md](../ci/RELEASING.md), [../ci/signing/PLAN.md](../ci/signing/PLAN.md), [../install/INSTALL-ARCH.md](../install/INSTALL-ARCH.md)), so the image build consumes them and adds no new trust path. (4) The local KVM bed exists (`tests/vm/`, V1 to V22) and is how phase 1 is tested before any Proxmox run.

**Decision already recorded (kept).** Owner, 2026-11-23: "takeover should run on first boot, we should have snaper for the whole system but /var/lib/dmz should have snapshots and restore points of it's own." So the takeover runs automatically at first boot on the target hardware (a box whose default route is not on the WAN NIC is refused by the takeover's own checks and left at the installer login with the reason in the MOTD), and `/var/lib/dmz` gets its own snapshots (phase 2, annex A3).

## 1. Image kinds and contents

| Image | For | Boot | Built by |
|---|---|---|---|
| `dmzd-<ver>-x86_64.iso` | bare metal, USB stick or virtual CD | UEFI and BIOS (archiso syslinux and systemd-boot) | `mkarchiso` with the profile of section 2 |
| `dmzd-<ver>-x86_64.qcow2` | KVM, Proxmox template, the local bed | UEFI (OVMF) and BIOS, serial console | a script that installs the same package set into a disk with `pacstrap`, then `qemu-img convert` |
| `SHA256SUMS`, `SHA256SUMS.asc`, `<image>.sig`, `packages.txt` | verification and the list of every package and version in the image | | the image job (section 3) and the owner's signing step |

arm64 is out of scope. A raw `dd` image is not a separate product in phase 1: the user can `qemu-img convert -O raw` the qcow2 (the install page says so).

**What each contains.** Common to both: `base`, a kernel (decision 2 of section 6), `linux-firmware` (the full set in phase 1; a trimmed set is a later size question, FUTURE-PLANS wireless question 2), `intel-ucode`, `amd-ucode`, `openssh`, `nftables`, `qemu-guest-agent` (harmless on metal, needed on the bed), `dmzd-all` (which pulls `dmzd`, `dmzd-tools`, `dmzd-features`, `dmzd-webbs` and `dmzd-keyring`), and the dmzd registry with its key already trusted. Not in the image: any `gateway.yml`, any secret, any machine-id, ssh host key or admin code. All of that is made at first boot, because one image is cloned onto many boxes.

- **ISO**: a live system. It boots to a console with a MOTD ("this is the dmzd installer image") and a login (decision 4). Phase 1 installs with a small script `dmzd-image-install` (disk, hostname, root password, optional ssh key; `pacstrap` the package list from the ISO's own offline repository, `genfstab`, boot loader, enable the first-boot unit). The archinstall generator of annex A1 replaces that script in phase 2. A live boot without installing is also valid (a rescue and trial mode); the first-boot unit does not run there.
- **qcow2**: an already installed system (ext4 root in phase 1, GPT with an ESP and a BIOS boot partition, GRUB). Growing the root on first boot is part of the first-boot unit.
- **Installer login and webbs at startup**: after the first-boot takeover the box is in provisioning mode (R-CLI-73): webbs on the management address (R-WEB-65, R-WEB-59), the `installer` login (R-SEC-44, R-SEC-46, R-WEB-60) and the MOTD with the codes and URL (R-CLI-74). The image only enables the units `dmzd-all` already ships; it adds none of these behaviours.
- **First-boot takeover on the target hardware**: a oneshot unit `dmzd-image-firstboot.service` (section 2) runs `dmzctl takeover` once. **To verify before building:** the takeover asks for the LAN NIC and address unless they are given as flags; unattended it needs a rule for choosing them (decision 3). It must not run in the live ISO session, and not when a takeover is already recorded in `/var/lib/dmz`.

## 2. The archiso profile: layout

A profile derived from archiso's `releng` profile (copy and change; do not fork the archiso scripts). Files a later step creates under `packaging/image/` (none exist yet):

```
packaging/image/
  README.md                  how to build locally and what CI does (short)
  build.sh                   entry point: build.sh iso|qcow2|all OUTDIR (root; in an Arch container or a throwaway VM)
  profile/
    profiledef.sh            iso_name=dmzd, iso_version=<dmzd version>, bootmodes bios.syslinux and uefi.systemd-boot, squashfs, file_permissions for the files below
    packages.x86_64          one package per line: the common set of section 1, releng's live tools, arch-install-scripts, gptfdisk, dosfstools, e2fsprogs, grub, efibootmgr, dmzd-all
    pacman.conf              build-time pacman.conf: Arch repositories pinned to one dated archive, plus the dmzd registry section (testing or stable, decision 5), SigLevel at the default (never Optional or TrustAll)
    airootfs/                overlay copied onto the live root
      etc/pacman.conf        the same repositories, so an installed system keeps the registry
      etc/motd               live text: which image, how to install (run dmzd-image-install)
      etc/hostname, etc/locale.conf, etc/vconsole.conf
      etc/systemd/system/dmzd-image-firstboot.service    oneshot, After=network-online.target, guarded (below); enabled by the install step only, not in the live system
      etc/systemd/system/multi-user.target.wants/        sshd, qemu-guest-agent
      usr/local/bin/dmzd-image-install                   phase 1 installer: disk, questions, pacstrap, boot loader
      usr/lib/dmzd-image/firstboot                       shell: machine-id, ssh host keys, grow the root, `dmzctl takeover` with the NIC rule, then the done marker
      usr/lib/dmzd-image/packages.list                   the package list, kept on the installed system for the record
    efiboot/ syslinux/ grub/ boot menu files from releng, titled "dmzd installer", serial console in every entry (console=tty0 console=ttyS0,115200)
  qcow2/
    make-disk.sh             parted, mkfs, pacstrap from the same package list, grub-install (BIOS and UEFI), enable the first-boot unit, `qemu-img convert -c -O qcow2`
  keys/                      not a copy: build.sh reads packaging/keys/dmzd-keyring.asc and the Forgejo key fingerprint 22D333108EE6BE1EA7A4A4214480564A7CB251A9 (as INSTALL-ARCH.md step 1: print the fingerprint, compare, then pacman-key --add and --lsign-key) and initialises the image's keyring at build time (pacman-key --init, --populate archlinux and dmzd)
```

**Where the dmzd package comes from at build time.** From the signed dmzd registry only, through the `pacman.conf` above, never from a `makepkg` of the working tree. `build.sh` takes the dmzd version as an input (`DMZD_VERSION`, default the tag the job runs for) and fails unless `pacman -Si dmzd-all` reports exactly that version. A local test of an unreleased build may add a `file://` repository to a local profile; CI never does. The Arch base packages come from the Arch Linux Archive of one pinned date (archive.archlinux.org, `repos/YYYY/MM/DD`, the same date as the CI container tag), so an image can be rebuilt.

**The first-boot guard.** The unit is enabled by the install step (the installer script and `make-disk.sh`), not in the live ISO, and has `ConditionPathExists=!/var/lib/dmz/.image-firstboot-done`. A refused or rolled-back takeover leaves the box at the installer login with the reason in the MOTD and writes no done marker; whether it retries on the next boot is open (decision 3), because a retry that touches the network on every boot is not wanted.

## 3. The CI job: `.forgejo/workflows/release-image.yml`

New workflow, not built. The conventions of `release.yml` and `publish.yml`: `runs-on: docker`, inside `container: archlinux:base-<pinned>` (the job container has no docker CLI, CI run 45), actions pinned by commit, `DMZD_RELEASE_TOKEN` as the only secret it writes with.

**Trigger:** `release: types: [published]` (as `publish.yml`; whether this Forgejo delivers the event is unverified, see docs/ci/FORGEJO-SETUP.md) and `workflow_dispatch` with the input `tag`. It is a separate workflow on purpose: an image failure must never block or undo a package release. Its own concurrency group `release-image`; never on a rig runner.

**Runner question (first step of the work).** `mkarchiso` needs root, loop devices or a privileged container, and about 4 GB of free disk. The `docker` runner may not allow that. Step 1 of section 7 is a probe workflow like `runner-probe.yml`. If it fails, the fallback is a VM-class runner label, decided with the owner.

**Steps.**

1. `verify`: the release `<tag>` is published and signed: `packaging/ci/verify-signed.sh` against `packaging/keys/dmzd-keyring.asc` and `DMZD_RELEASE_FPR` (the refusal of `publish.yml`), and the registry reports `dmzd-all` at that version. No signed release, no image.
2. `prepare`: `pacman -Syu --noconfirm --needed archiso arch-install-scripts qemu-img grub dosfstools e2fsprogs gptfdisk python curl gnupg nodejs git`.
3. `build-iso`: `packaging/image/build.sh iso out/`.
4. `build-qcow2`: `packaging/image/build.sh qcow2 out/`.
5. `check`: offline checks, no VM: `dmzd-all` at the tag's version inside the squashfs and the qcow2 (mount read-only), the `dmzd` keyring populated, no `gateway.yml`, no machine-id and no ssh host keys in either image, `packages.txt` written from `pacman -Q`.
6. `sums`: `SHA256SUMS` over the ISO, the qcow2 and `packages.txt`.
7. `upload`: the files go to a **draft** image release `image-vX.Y.Z` (a tag prefix like `webbs-v`, which `release.sh` already supports through `TAG_PREFIX`), never onto the public page of the package release. Where images finally live is decision 5.
8. **Signing, by the owner, on their own hardware key.** CI never holds the release key. The owner runs, as for packages:

       packaging/ci/sign-release.sh image-vX.Y.Z

   `sign-release.sh` needs a small extension for the `image-v` tag form and to sign the image files with `.sig` as it already does for tarballs (work step 5). It downloads the draft, checks it against `SHA256SUMS`, signs the images and a rewritten `SHA256SUMS`, runs `verify-signed.sh`, and attaches the result to the draft. **An unsigned image is never published**: when the owner publishes the image release, a job `release-image-publish` in the same workflow runs `verify-signed.sh` and fails if `SHA256SUMS.asc` or any `.sig` is missing or wrong; nothing is copied to a public location (download page, registry) unless that check passed. Until then the files are in a draft only the owner can publish.

**Run artifacts** (30 days, for debugging): the ISO, the qcow2, `SHA256SUMS`, `packages.txt`. Published only after signing.

## 4. How each step is tested without hardware

1. **Offline checks** (step 5 above) in CI, no VM.
2. **The local KVM bed boots the produced qcow2**: a new scenario **V23** in `tests/vm/flow.py` (V22 is the last). It starts from a copy of the qcow2 (`vm.py start` already takes a `--base`) with three NICs (WAN by user networking, two LAN hubs). Checks, through the guest agent as the other scenarios do: first boot finished (the done marker), the takeover ran and confirmed, provisioning mode is on (R-CLI-73), webbs answers on the management address (through a `hostfwd`), the `installer` login shows the dialog, two copies of the same qcow2 get different machine-ids and ssh host keys, and a second boot does not run the takeover again.
   **Ports to reserve.** In use today: hub ports 12345, 12346, 12350 to 12353, 12360, 12370, 12380 to 12383, 12390 to 12392, 12396 to 12398 and 14400; host forward 18080; seed HTTP 8765. V23 takes hub ports **12400 to 12403** (two nodes, two hubs each) and host forward **18090**. Re-check `tests/vm/flow.py` for collisions when V23 is written.
3. **The ISO in QEMU** (scenario V24, later): boot the ISO under OVMF and SeaBIOS with a blank disk, run `dmzd-image-install` over the serial console, reboot from the disk, then the V23 checks. The live image enables the guest agent so the bed can drive it.
4. **A Proxmox run, later**: a hand-dispatched workflow creates a VM from the qcow2 and boots the ISO on a Proxmox node. The matrix of the earlier plan stays (UEFI and BIOS, virtio and e1000, 2 to 4 NICs, one pair of VMs). Its own concurrency group, the API token in `credentials/`. Not needed for the first image.
5. **Real hardware**: one box, once, before the first published image, recorded in a summary.

Per CLAUDE.md, a change to takeover or first-boot behaviour runs on the bed before any rig run.

## 5. Out of scope for phase 1

- archinstall and its generator (annex A1), Btrfs, snapper, limine, the recovery console, factory reset, Secure Boot: the annex keeps all of it.
- arm64, PXE or network install, an offline mirror beyond the ISO's own repository.
- Updating a box by image: updates are `pacman -Syu` against the registry (decision 6).
- **Minimal first version of snapper and limine (phase 2, first step):** the installed qcow2 (not the ISO) moves to a Btrfs root with the subvolumes of annex A3 and one snapper config `root` with two kinds of snapshot, `factory` (end of install) and one pre/post pair per pacman transaction (`snap-pac`). limine boots it with the kernel and initramfs on the ESP and a `limine.conf` rendered by a dmzd hook for the current kernel only. No snapshot menu, no `dmz` snapper config, no recovery commands; those follow once this is proven on the bed. GRUB versus limine stays open (annex A2, options a and b).

## 6. Open decisions for the owner

Not raised yet. Raise each as a decision record when the work starts (CLAUDE.md: next free id in its area, row in docs/dev/OPEN-QUESTIONS.md); the ids are taken from the directory then.

1. **Image signing key.** Recommendation: the existing owner release key through `sign-release.sh` with an `image-v` tag form; no new key, no CI-held key. Verification uses the pinned `DMZD_RELEASE_FPR` and `packaging/keys/dmzd-keyring.asc`.
2. **Which kernel.** `linux`, `linux-lts` or both. Recommendation: `linux-lts` only (a firewall wants a stable kernel; nftables, wireguard and conntrack are in-tree), unless the bed shows a feature dmzd needs missing there. The version is pinned by the dated archive.
3. **Unattended or not.** Recommendation: first boot is unattended with a fixed rule (WAN is the NIC with the default route after DHCP; the management NIC is the first other NIC with a link; the address a fixed default such as 192.168.10.1/24, overridable by a file on the ISO or the ESP), a refusal leaves the box at the installer login, and the retry is manual. The installation itself asks four things (disk, hostname, root password, ssh key) and accepts an answer file for repeats (annex A1).
4. **Live-mode login.** Recommendation: no autologin and no empty password; a root password generated at boot and shown once on the console and the serial line, the way the installer codes are (R-CLI-74).
5. **Where images are published and for how long.** Recommendation: a Forgejo release `image-vX.Y.Z` per dmzd release (the package registry is for packages, not 1 GB images), the latest three kept, older ones deleted by hand like packages. Registry channel in the image: the stable group once it has a release, testing until then.
6. **Update path.** Recommendation: an installed image is an ordinary Arch box with the dmzd registry and updates by `pacman -Syu`; a new image is for new boxes only, and a reinstall of a configured box is a restore from `dmzctl backup`. Snapshots (phase 2) make updates reversible.
7. **GRUB or systemd-boot for phase 1.** Recommendation: GRUB (one install serves BIOS and UEFI), with limine considered in phase 2.
8. Carried from the earlier plan (phase 2): the ESP kernel sync (annex A2), the recovery network state `dmz.recovery=1` (hold ruleset only, or the snapshot's configuration), and the installer question list (annex A1).

## 7. Work breakdown and order

Sizes: S under half a day, M about a day, L two to three days. Each step ends with `make check` and its own commit; decisions of section 6 are raised before step 2.

| # | Step | Size | Done when |
|---|---|---|---|
| 1 | Probe workflow: can the `docker` runner run `mkarchiso` (privileged, loop, disk)? Raise decisions 1 to 7 | S | the answer is in the job log; records on master |
| 2 | `packaging/image/profile/` and `build.sh iso`, built locally in a throwaway VM or container | M | an ISO that boots under QEMU (OVMF and SeaBIOS) to the live console |
| 3 | `qcow2/make-disk.sh`, the first-boot unit and script, the NIC rule | M | a qcow2 that boots to provisioning on the bed by hand |
| 4 | Scenario V23 and the offline checks | M | `python3 tests/vm/flow.py V23` green; the CI check step passes locally |
| 5 | `release-image.yml`, the `image-v` tag form in `release.sh` and `sign-release.sh`, the publish gate; a dry run by dispatch | L | an unsigned draft is refused by the gate; the owner signs one and the gate accepts it |
| 6 | `dmzd-image-install` and scenario V24 (ISO install on the bed) | L | V24 green |
| 7 | Install page `docs/install/INSTALL-IMAGE.md` (with its row in docs/README.md), a spec area with named tests, one real box | M | the owner publishes the first signed image |
| 8 | Proxmox job | L | green on the matrix (after the first image) |
| 9 | Phase 2: minimal Btrfs, snapper, limine (section 5), then the archinstall generator, then recovery | several L | each as the annex says |

Order: 1; then 2 and 3 in either order; 4, 5, 6, 7; 8 and 9 after the first published image. Rough total for steps 1 to 7: about two weeks of active work, with most of the risk in step 1 (the runner) and step 3 (the unattended NIC rule).

## 8. Rapid deployment from the ISO

Added 2026-12-01 after the owner's request ("can we make a customized arch installer? We want to rapidly deploy from an ISO."). Direct answer: **yes, and it is the phase 1 ISO of sections 1 and 2 with one more input, a seed.** Phase 1 already has `dmzd-image-install` (four questions) and a first-boot takeover; this section makes every question answerable without a keyboard. Nothing here is built; all names are proposals.

**What the live ISO reads.** At boot a unit `dmzd-image-seed.service` looks for a seed, in this order, first hit wins, and prints which one it used on the console:

1. **Kernel command line**: `dmzd.seed=<url>` (http or https, fetched with curl; `dmzd.seed=file:/path` for a file on the ISO). Edit the boot entry once, or bake it into a customized copy of the ISO. Small keys (`dmzd.disk=`, `dmzd.hostname=`) are allowed for the trivial case.
2. **A labelled device**: a filesystem labelled `DMZSEED` (vfat or ext4, a second USB stick) holding `seed.yml` and optional files. The same idea as cloud-init's `CIDATA`, with a different label so the live ISO does not depend on cloud-init (section 9 feeds both from one source).
3. **A data partition on the ISO stick**: a `seed/` directory that `dmzd-image-seed` mounts. **Unverified** that archiso's hybrid ISO tolerates an extra partition on every firmware; step A checks.
4. None found: the interactive `dmzd-image-install` of section 1.

**What `seed.yml` carries.** A typed model in Go, validated before anything is touched; it is the answer file of annex A1 (`dmzd-install.yml`), so there is one format.

| Key | Meaning | Default |
|---|---|---|
| `disk` | device, `/dev/disk/by-id/...`, or `only` (refuse unless exactly one non-removable disk) | `only` |
| `confirm_wipe` | must be `true` for an unattended wipe; absent means the installer stops at the prompt | absent |
| `hostname`, `timezone`, `keymap` | | `dmz-<3 MAC bytes>`, UTC, us |
| `admin_ssh_keys` | public keys for the admin user (a URL such as `https://github.com/<user>.keys` is fetched at install) | none |
| `root_password_hash` | a hash only, never clear text | none (console login by generated code, decision 4) |
| `takeover` | `none`, `takeover` (run `dmzctl bootstrap` with `gateway`), `provision` (`dmzctl provision start`, finish in webbs), `join` | `provision` |
| `gateway` | path or URL of a `gateway.yml` (no secrets in it) | none |
| `join_token` | for `join`: the token of `dmzctl bootstrap --join`, or its URL | none |
| `nics` | `wan:` and `mgmt:` by MAC, overriding the NIC rule of decision 3 | the rule |

**How an unattended install ends in a booted, taken-over box.**

1. The ISO boots, the seed is found and validated. A bad seed stops with the error on the console and the serial line; nothing is written.
2. Partition, `pacstrap` from the ISO's offline repository (the install itself needs no network), boot loader, enable `dmzd-image-firstboot.service`, copy the seed's files to `/var/lib/dmz/seed/` (0700), reboot from the disk.
3. First boot (guard of section 2): machine-id and ssh host keys, grow the root, then by `takeover`: `dmzctl bootstrap` with the seed's `gateway.yml`, or `dmzctl provision start` (R-CLI-73), or `dmzctl bootstrap --join <token>` for a pair's second node (R-CLI-52, R-CLI-79). **Verify the exact flags against `dmzctl help bootstrap` before step B; the names here are descriptive.**
4. **The rollback window.** The takeover arms a timed rollback (R-CLI-52 F2) that restores the old network unless the box is confirmed. Unattended there is no admin, so the first-boot script confirms itself **only after its own checks pass**: the management address answers on the new NIC, the default route is on WAN, `dmzctl doctor` shows no FIX. If a check fails it does nothing, the window expires, the rollback restores the pre-takeover state, the box stays at the installer login with the reason in the MOTD, and no done marker is written. A self-confirm that does not check is not allowed. Proposed: window 5 minutes, checks done in under 2. **Decided (owner, 2026-12-01, asked whether an unattended ISO install may confirm its own takeover): "Yes to iso takeover."** The self-confirm stays conditional on its own checks passing, as written here.
5. After a `provision` seed, provisioning mode stays until the admin finishes in webbs; after a `takeover` or `join` seed with a complete `gateway.yml` it ends at the first confirmed full configuration (R-CLI-73).

**Time budget (estimates, unmeasured; work item G measures them):** boot to seed 40 s; partition and `pacstrap` 60 to 120 s on an SSD (about 800 MB); reboot 30 s; first-boot work 30 s; takeover, checks, confirm 60 to 150 s. **About 5 to 7 minutes** from power on to a taken-over box with a ready `gateway.yml`; a slow USB stick adds minutes. A qcow2 clone (section 9) skips the install: about 1 to 2 minutes.

**Security of the seed.** A seed stick carries `gateway.yml` and maybe a join token: treat it like a key. The token should be single use and short lived (**unverified** whether `--join` bundles expire; decision 4), the installer deletes `/var/lib/dmz/seed/` after the takeover is confirmed, and the installed system never mounts the stick again.

## 9. cloud-init for initial provisioning

Added 2026-12-01 ("work out how to setup cloudinit for initial provisioning"). The ISO is for metal; cloud-init is for virtual boxes (Proxmox, KVM, the local bed) and is already how the Fedora plan seeds its guest (FEDORA-PLAN.md section 4.1). Nothing here is built.

**Which image.**

| | Arch cloud image (arch-boxes) | our qcow2 (section 1) plus `cloud-init` |
|---|---|---|
| Content | upstream base with cloud-init; dmzd installed at first boot by `runcmd` (needs network and the registry) | `dmzd-all` already inside; first boot only configures |
| Trust path | two: Arch's signing, then our key added at run time | one: the signed dmzd image (section 3) |
| Cost | none to build | one package and two config files |
| Today | the base of `tests/vm/setup.sh` | proposed |

Recommendation: **our qcow2 with `cloud-init` installed** is the product (one trust path, no network at first boot). The arch-boxes image stays the bed's base and the "only upstream Arch at hand" route, with `tools/dmzd-setup-arch.sh` called from `runcmd`. Fedora cloud images use `tools/dmzd-setup-fedora.sh` the same way; **Debian has no dmzd package yet** (other-distro daemon packages are later).

**The seed.**

- **NoCloud**: a volume labelled `cidata` (iso9660 or vfat) with `user-data`, `meta-data` (`instance-id`, `local-hostname`) and optionally `network-config`. Build with `cloud-localds seed.iso user-data meta-data`. KVM: attach as a CD or second disk (the bed does). It can also come over HTTP with `ds=nocloud;s=http://host/` on the kernel command line.
- **Proxmox's own cloud-init drive** (`qm set <id> --ide2 <storage>:cloudinit`, with `--ciuser`, `--sshkeys`, `--ipconfig0`) generates a NoCloud seed. `--cicustom "user=<storage>:snippets/<file>.yml"` replaces the generated user-data, and Proxmox then no longer applies `--ciuser` and `--sshkeys`, so the snippet must define the users itself. The storage needs the `snippets` content type. **Verify on a Proxmox node**; the property names are from memory.
- The image sets `datasource_list: [NoCloud, ConfigDrive, None]` in `/etc/cloud/cloud.cfg.d/` (no slow cloud probes). The same file works on every distro.

**Modules that matter.**

| Module | Use | Note |
|---|---|---|
| `users`, `ssh_authorized_keys`, `disable_root` | the admin user and key | dmzd's own `installer` account (R-SEC-44) is never created here |
| `hostname`, `manage_etc_hosts` | the node name | must match `gateway.yml` for an HA node |
| `write_files` | `/etc/dmz/gateway.yml` (root, 0640), the seed files | **never secrets** (below) |
| `runcmd` | one line: `dmzctl bootstrap` with the file, or `--join <token>` | runs once, last |
| `package_update`, `packages` | only the arch-boxes route | not needed with our qcow2 |
| `ssh_pwauth: false`, `ssh_deletekeys` | host keys regenerated per instance | |
| `network` | see below | must be off |

**What must never go into user-data.** Anything in `secrets_needed`: the HA auth password, the sync key, WireGuard private keys, API tokens, TLS keys. user-data is stored unencrypted wherever the hypervisor keeps it (the Proxmox snippet and VM config, the `cidata` volume), is readable by anyone with access to that datastore, is copied into the guest under `/var/lib/cloud/` (**unverified** which parts of it cloud-init logs on errors), and on clouds is served unauthenticated by the metadata service. So the seed carries a `gateway.yml` that names its secrets and a **single-use, short-lived bootstrap token**; secrets are generated on the box (`dmzctl bootstrap`, `dmzctl secret generate`) or arrive over the join channel (R-CLI-79). A seed with a clear-text secret is a defect; `dmzctl seed check` (proposed, S) refuses it.

**The conflict with dmzd's network ownership.** After the takeover the files in `/etc/systemd/network` are dmzd's (R-NET, R-CLI-52). By default cloud-init renders network config on boot for datasources that supply one (and on Fedora may reassert NetworkManager profiles), which would fight the apply (FEDORA-PLAN.md risk 4). Rule: the image ships `/etc/cloud/cloud.cfg.d/99-dmzd-network.cfg` with `network: {config: disabled}`. The first address comes from the DHCP the image already does (section 1 NIC rule), the real configuration from `gateway.yml` through the takeover. A seed's `network-config` and Proxmox's `--ipconfig0` are then ignored by design; the install page says so. A static first-boot management address therefore comes from the seed's `gateway.yml`, not from cloud-init.

**Clones and machine-id.** A clone copies `/etc/machine-id`; the rig-fedora nodes shared one, which gives equal DHCP client ids and IPv6 interface ids and can collide in HA identity. Rules: the image ships an **empty** `/etc/machine-id` (section 1); a template that has booted is cleaned with `cloud-init clean --logs --machine-id --seed` before conversion (**verify `--machine-id` exists in the shipped cloud-init**; else `truncate -s0 /etc/machine-id` and remove `/var/lib/dbus/machine-id`). cloud-init regenerates ssh host keys when the instance-id changes, and a Proxmox clone gets a new instance-id. The first-boot script refuses the takeover with a clear line when `/etc/machine-id` is empty-but-unregenerated or equal to the one in the seed's record, and doctor gets a matching check (proposed).

**HA secondary and the join token.** Node 1 runs `dmzctl bootstrap` and prints a join bundle (R-CLI-79). Node 2's seed carries the **token only**; its `runcmd` runs `dmzctl bootstrap --join <token>` and the HA secret and sync key arrive over the channel. Node 1 must be up, confirmed and reachable from node 2's first boot, so a pair is built in order: node 1, then node 2's seed rendered with the live token. cloud-init cannot order two machines; this is an admin-side helper (work item E).

**Idempotency.** cloud-init runs `runcmd` and `write_files` once per instance-id: a reboot does not rerun them, a new instance-id (a clone, a re-seeded template) does. The `runcmd` line is itself guarded by the done marker of section 2 (`/var/lib/dmz/.image-firstboot-done`), so the image's first-boot unit and cloud-init never both run the takeover: with a cloud-init `runcmd` present the unit stands down, without one it runs alone (decision 6). A failed takeover leaves the marker unset and cloud-init does not retry; the admin reruns with `cloud-init clean --logs` and a reboot, or by hand. A script on the host knows it ended through `cloud-init status --wait` (over the guest agent).

**One seed for both.** The ISO's `seed.yml` (section 8) and the cloud-init payload carry the same `gateway.yml` and token: on the ISO as `DMZSEED`, in a VM as `cidata` with a `write_files` of the seed and a `runcmd` calling the same `dmzd-image-seed --from /var/lib/dmz/seed`. One reader, two carriers.

**Fedora and Debian.** The same `user-data` works. Differences: package line (`dnf`, `apt`, or none with our image), the default user name (`fedora`, `debian`, `arch`; define the user explicitly), the network renderer (disabled anyway), and on Fedora the SELinux label of files that `write_files` puts in `/etc/dmz` (`restorecon -R /etc/dmz` in `runcmd`; **unverified**). Fedora Cloud Base and Debian genericcloud are the upstream images until a dmzd image exists for that distro.

## 10. Decisions to raise and work items (proposed, not created)

Raise as `Q-IMAGE-n` when the work starts (ids from the directory; there is no IMAGE area yet, so the first record also names it).

1. **Seed format and carriers.** (a) one `seed.yml` read from the cmdline URL, a `DMZSEED` volume and an ISO partition, one reader (recommended); (b) cloud-init only, also on the ISO (one mechanism, but a heavy second owner of the system on a firewall ISO); (c) archinstall `--config` only (annex A1). Recommendation (a), with cloud-init as the VM carrier of the same file.
2. **Product image for VMs.** (a) our qcow2 with cloud-init, network disabled, empty machine-id (recommended); (b) arch-boxes plus `runcmd` install. arch-boxes stays the bed's base either way.
3. **Self-confirm of the takeover when unattended.** (a) never, an admin confirms (defeats unattended); (b) self-confirm after the checks of section 8 step 4 (recommended); (c) no rollback window for seeded installs (rejected: a site box can be lost). Owner's call because it turns R-CLI-52's "an admin confirms" into "or the box's own checks do".
4. **What a seed may carry.** (a) secret names and a single-use token only, with `dmzctl seed check` refusing clear text (recommended); (b) secrets allowed with a warning. Also whether `--join` tokens expire (read R-CLI-79; if not, a spec change).
5. **Wipe consent.** `confirm_wipe: true` in the seed (recommended); or a cmdline flag; or both. A stick left in a running box must never reinstall it: the seed is honoured only on a disk without the done marker or with `confirm_wipe`.
6. **First-boot owner when both exist.** The image unit stands down when a cloud-init `runcmd` is present (recommended), or cloud-init always owns first boot.

**Added work items** (sizes as section 7; they extend its table):

| # | Step | Size | Done when |
|---|---|---|---|
| A | `dmzd-image-seed` (Go, typed model, validation, the three carriers), `dmzd-image-install --seed`; spec area and tests | M | an ISO in QEMU installs unattended from each carrier (V24 extended) |
| B | Unattended first boot: the NIC rule, self-confirm after checks, the rollback-expiry outcome; verify the `bootstrap` flags | M | V23 and V24 green, plus a scenario where a check fails and the rollback runs |
| C | cloud-init in the qcow2: `99-dmzd-network.cfg`, datasource list, empty machine-id, template clean script, stand-down rule, `dmzctl seed check` | M | V23 boots from a `cidata` seed; two clones get distinct machine-ids and host keys |
| D | Proxmox template recipe and a hand-dispatched workflow using `cicustom` (extends section 7 step 8) | M | one VM cloned and taken over on a Proxmox node |
| E | HA pair helper: renders node 2's seed from node 1's live token | M | a pair built from two seeds on the bed |
| F | `INSTALL-IMAGE.md` pages for seed and cloud-init, Fedora and Debian notes | S | rows in docs/README.md |
| G | Measure the section 8 time budget in V24 | S | numbers in a summary |

Order: decisions 1 to 4; A and B with steps 2, 3, 6 of section 7; C with step 4; then D to G. About one week on top of section 7's two.

---

# Annex: the full-system design (phase 2, kept from 2026-11-23)

The text below is the earlier plan for the archinstall generator, limine, the Btrfs layout, snapper and recovery. Its "section N" references use the numbering of the earlier plan (A1 is its 2a, A2 its 3, A3 its 4, A4 its 5, A5 its 6); its list of open questions is folded into section 6 above. It is still a plan and nothing in it is built.

### A1. The installer: an archinstall answer-file generator

Owner's first idea (2026-11-23): "create an archinstall modification/script generator that would permit flexibility with minimal admin interaction". The installer will probably ask about a dozen questions. Sketch:

- **Build on archinstall, do not fork it.** archinstall already installs from a JSON configuration (`--config`, with credentials in a separate `--creds` file) and can run a custom script. dmzd adds a small **generator**, `dmzd-install`, on the ISO. It asks the questions (or reads an answer file), writes archinstall's configuration and credentials files from a typed model (the rule for rendered output applies here too), runs archinstall, then runs dmzd's post-install step in the new system.
- **Post-install step** (in the chroot): the dmzd repository and its keys (as in [../install/INSTALL-ARCH.md](../install/INSTALL-ARCH.md)), `dmzd-all`, the Btrfs subvolumes and the two snapper configs (sections 4 and 5), the limine entries and the ESP kernel sync (section 3), the `factory` snapshot, and the first-boot unit that runs the takeover (section 1, item 2).
- **Minimal interaction:** every question has a default the generator can work out (the only disk, the NIC with a link and a DHCP lease as WAN, the hostname from the MAC). The admin presses Enter through them or changes one. A **finished answer file** (`dmzd-install.yml`, written at the end of every install and kept in `/var/lib/dmz`) makes the next install of the same kind fully unattended. It can be read from a second USB partition, a URL passed on the kernel command line, or the ISO's own folder. Secrets are never written to the kept answer file, and passwords are asked for or generated.
- **The candidate dozen questions:**

  | # | Question | Default |
  |---|---|---|
  | 1 | Target disk (it is wiped) | the only disk, else ask |
  | 2 | Hostname | `dmz-<last 3 MAC bytes>` |
  | 3 | Time zone | UTC |
  | 4 | Keyboard layout (console) | us |
  | 5 | Shape: standalone, VIP pair, shared-WAN pair (node 1 or 2) | standalone |
  | 6 | WAN NIC | the NIC with a link and a lease |
  | 7 | Management NIC and address (where webbs listens in provisioning) | the first LAN NIC, DHCP |
  | 8 | Root password (console recovery, section 6) | ask, or generate and show once |
  | 9 | Admin ssh public key (paste, USB file or URL) | none (console only) |
  | 10 | Package source: online mirror and dmzd repository, or the packages on the ISO (offline) | online, falling back to the ISO |
  | 11 | Serial console on/off and its speed | on, 115200 |
  | 12 | Snapshot retention (number of apply and upgrade snapshots) | 10 |

  The network configuration itself stays out of the installer: the takeover and provisioning (webbs, the installer dialog) do that on the running box, as they do today.
- **Open:** whether archinstall's Limine support in the version on the ISO is enough, or whether the generator installs limine itself in the post-install step (archinstall then installs no boot loader). Also, how closely the generator is tied to archinstall's configuration format between releases: pin the archinstall version per image, and test the generator against it in CI.

### A2. Boot: limine

- **Why limine:** a small, fast boot loader. One configuration file (`limine.conf`), BIOS and UEFI from the same install, and hybrid ISO boot for the installer image.
- **Constraint:** limine reads only FAT (and ISO 9660) partitions. It cannot read Btrfs, so **the kernels and initramfs images live on the ESP**, not in the root filesystem. A snapper rollback of `/` therefore does not roll back the kernel by itself. The design has to keep one kernel and initramfs per bootable snapshot (or per kernel version a snapshot needs) on the ESP, and write limine entries for them.
- **Options for that** (decision needed when the work starts):
  - (a) The community tools `limine-snapper-sync` and `limine-mkinitcpio-hook`. They do what we need, but they come from the AUR or CachyOS repositories, not the Arch repositories. They would be a new external dependency in the image and need a [DEPS.md](DEPS.md)-style entry.
  - (b) A small dmzd-owned hook (pacman hook plus snapper plugin) that copies `vmlinuz-*` and the initramfs into `/boot/efi/dmz/<snapshot-id>/` and renders `limine.conf` from a typed list of snapshots. This follows the rule that rendered output comes from a typed model.
- **ESP size:** 2 GiB. Keeping several kernels and initramfs images (about 60 to 150 MB per set with fallback images) needs room. The hook prunes the ESP in step with snapper's cleanup.
- **Secure Boot**: later. limine supports enrolled config hashes, and `sbctl` signing fits. See [SECURITY-PLANS.md](SECURITY-PLANS.md).
- **Serial console:** every boot entry has `console=tty0 console=ttyS0,115200`, so an appliance with no screen and every Proxmox VM (CI drives it over serial) shows the boot menu, the recovery menu and the login.

### A3. Disk layout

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

### A4. Snapper: whole-system snapshots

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

### A5. Recovery at the console

The aim is a **completed recovery**: an admin at the console (or on the serial line) gets from "the box is broken" to "the box runs a known-good snapshot, verified" without a rescue USB stick.

1. **Boot menu** (limine): the default entry, then a submenu *Snapshots* with one entry per bootable snapshot (newest first, with date, event and dmzd version), then *Recovery console* and *Factory reset*.
2. **Booting a snapshot** boots it read-only with an overlay (the initramfs hook mounts a tmpfs overlay over the snapshot, as grub-btrfs's overlayfs hook does), so the admin can try it without changing anything. The MOTD says `booted from snapshot N (read-only trial)`.
3. **Safe network state while recovering**: an entry with `dmz.recovery=1` on the kernel command line makes dmzd start in the hold ruleset only. That means ssh on the management side, no forwarding and no HA participation. The box is then safe to work on even when the snapshot's configuration is the problem. (This is a new daemon behaviour and needs a requirement and a decision.)
4. **Making it permanent**: from the trial boot, `dmzctl recover --to N` (a wrapper over `snapper rollback N`, the ESP kernel sync and `limine.conf`) creates the new default subvolume. It records a journal entry with the reason, reboots, and after the reboot runs `dmzctl doctor`. It prints `recovery complete` only when doctor and the post-boot checks pass, and otherwise names what failed.
5. **Recovery console** entry: boots the current system to a root shell on the console behind a password (the `rescue.target` model, with the root password required). It never autologins: physical console access is not authentication.
6. **Factory reset**: rolls back to `factory` and wipes `/var/lib/dmz`. The box comes up as if newly installed, with the takeover at first boot.

