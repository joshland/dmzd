# report-43: five bring-up defects of the takeover-first flow, found on a local KVM guest

- **Status:** items 1 to 4 fixed in 1.40.78, item 5 in 1.40.79 (local KVM proof: tests/vm/flow.py; rig proof pending)
- **Found:** 2026-11-22, the first run of the runbook's order (`dmzd-all` 1.40.77 from the registry, `dmzctl journal on`, `dmzctl takeover`) on an Arch
  cloud-image guest with two NICs (tests/vm/README.md), while rig 1b was down
- **Area:** cli (takeover, provisioning)
- **Requirements:** R-CLI-68, R-CLI-52 F2, R-CLI-73 (R-SEC-44), R-CLI-71, R-CLI-70 (R-APPLY-40)
- **Severity:** high: (1) and (3) leave a box that cannot be reached by ssh, or keeps the default-password account, after a reboot; (2) leaves a
  rolled-back box forwarding between its NICs with no firewall

## What happens

1. **Boot hangs after a takeover (R-CLI-68).** The takeover replaces systemd-timesyncd with chrony. systemd-time-wait-sync (enabled on the Arch cloud
   image) waits for timesyncd's "synchronised" signal, which never comes: the boot never reaches time-sync.target and sshd, ordered after it there,
   never starts after a reboot (`systemctl list-jobs`: sshd.service start waiting; `timedatectl`: synchronized yes).
2. **A rolled-back takeover keeps dmzd's host settings (R-CLI-52).** After the failed check "sshd" the network comes back, but `net.ipv4.ip_forward=1`
   with no nft table left, `disable_ipv6=1` on every interface (lo loses `::1`), `/etc/sysctl.d/90-dmz.conf`, `/etc/modules-load.d/dmz.conf`, an enabled
   `dmz-nic-tune.service` and chronyd running next to the restored timesyncd.
3. **Provisioning lost at a reboot (R-CLI-73, R-SEC-44).** webbs and both expiry timers are transient units: after a reboot `provision status` says on,
   webbs is not running, the opening is gone, and nothing would ever remove the installer account (default password).
4. **The console misses the end (R-CLI-71).** `dmzctl takeover` printed the log up to "Masked the suppressed services" and returned: the confirm writes
   the status `confirmed` before the auto-confirm prints "Verified and confirmed" and starts provisioning, so the webbs URL was only in the log file.
5. **No DNS of its own after a takeover (R-CLI-70).** The minimal config took the WAN's DNS servers from `/etc/resolv.conf`, which on a systemd-resolved
   box names only the stub 127.0.0.53 (skipped), and wrote none at all for a DHCP WAN. With `dns` off the apply writes `/etc/resolv.conf` only from
   `wan.dns` (R-APPLY-40) and the WAN `.network` takes no DNS from a lease, so resolved was left with no server and resolved through its built-in public
   fallback: a split-horizon or internal name (the rig's Forgejo, `git.ashbyte.com` = 10.77.0.156) no longer resolves, and a network that blocks outside
   DNS resolves nothing. **This is the likely cause of the rig 1b losses** (runner and log shipper gone, the node still answering ping): unproven, the
   nodes' logs are not reachable.

## Expected

A reboot after a takeover finishes the boot and starts sshd; a rolled-back box is as it was before; provisioning lasts its window across a reboot and
ends (account removed) after it; the console shows the whole result.

## Reproduction

`python3 tests/vm/flow.py` with the binaries of 1.40.77: V1.boot, V1.resume, V1.console, V1.dns, V2.sysctl, V2.lo6, V2.files and V3.dns fail.

## Where in the code

internal/ctl/host/suppress.go (Competitors), internal/ctl/host/before.go and host.go (saveBefore, the rollback script), internal/ctl/provision/provision.go
(runReinsert), internal/ctl/installer/installer.go, internal/ctl/host/detach.go (the follow loop).

## Fix and test

1. `systemd-time-wait-sync.service` is in the Competitors table under the time feature: TestSuppress_RCLI68_TimeWaitSyncGoesWithTimesyncd.
2. saveBefore records `sysctl -a` and which of dmzd's host files existed; the rollback script (`restoreHost`, before the network manager returns) puts
   each key of 90-dmz.conf back, removes dmzd's files and disables chronyd when it was off before: TestRollbackScript_RCLI52_KernelSettingsAndBootFilesComeBack.
3. `provision start` enables `dmz-provision-resume.service` (new, dmzd-tools: a oneshot running `dmzctl provision reinsert` at boot); reinsert starts
   webbs and each expiry timer that is missing for the time left, or ends provisioning after the window; `installer.Rearm`; the end disables the unit:
   TestProvisionReinsert_RCLI73_AfterARebootEverythingComesBackOrEnds.
4. The foreground waits (up to 2 minutes) for the takeover unit to end before printing its log: TestTakeover_RCLI71_ForegroundPrintsTheLogAfterTheUnitEnds.
5. Discovery reads resolved's upstream list (`/run/systemd/resolve/resolv.conf`) when `/etc/resolv.conf` names only the stub, and the minimal config
   writes `wan.dns` for a DHCP WAN too; the rollback puts `/etc/resolv.conf` and systemd-resolved back, which R-APPLY-40 replaced:
   TestFastTakeover_RCLI70_StaticWANKeepsTheDNSBehindTheResolvedStub, TestFastTakeover_RCLI70_MinimalConfig, TestRollbackScript_RCLI52_KernelSettingsAndBootFilesComeBack.
   Whether a DNS-off box should take its servers from the DHCP lease is a frozen request (docs/dev/NEXT-RELEASE.md section 0).

## Related decisions

Q-CLI-18 (takeover first), Q-CLI-16 (suppression).
