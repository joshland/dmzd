# report-80: a wrong mode on `/etc/dmz/ha` locks networkd out of the HA overlay key; nothing notices until the next boot

- **Status:** fixed on branch (field proof pending: after the upgrade and a reboot, `wgha0` is up and `dmzctl doctor` shows `ha.overlay-key` and `ha.overlay` ok)
- **Found:** 2026-11-30, the secondary of the field pair (shared-WAN HA), the first reboot after `ha add` (a kernel update), on 2.0.37
- **Area:** apply (`internal/apply/component.go` `linkOverlayKey`), doctor, the link-local HA overlay `wgha0` (R-SW-43)
- **Requirements:** R-SW-43 (Kea and conntrackd bind the overlay's inner address), R-SEC-41 (secret directories, amended), R-APPLY-61, R-DOC-10, R-SW-13
- **Severity:** high. After a reboot the node is not a standby: no `wgha0`, so Kea and conntrackd loop in their start step, the guard waits for
  Kea and keepalived never starts. A failover in that state loses DHCP and every flow. Before the reboot nothing shows it.

## What happens

systemd-networkd reads `/etc/dmz/ha/wgha0.key` (root:systemd-network 0640) as the user `systemd-network`, so it needs to traverse `/etc/dmz/ha`.
On the field node the directory had a mode or owner that did not let it (the key file itself was right). At boot:

    systemd-networkd: wgha0: Failed to read private key from '/etc/dmz/ha/wgha0.key', ignoring network device: Permission denied

then `dmz-ha-overlay-endpoint.service` fails (`Unable to modify interface: No such device`), `kea-dhcp4` and `conntrackd` stay `activating`
(their overlay drop-in waits 60 s for the inner address, fails, restarts every 5 s without limit), the guard reports "sync bound (60 s) reached,
still waiting for kea", keepalived stays inactive. `chown root:systemd-network /etc/dmz/ha; chmod 0750 /etc/dmz/ha; networkctl reload; systemctl
restart dmz-ha-overlay-endpoint` recovered the node in seconds.

Before the reboot the node looked healthy: the interface created at `ha add` time kept running, and the doctor, `ha status` and every apply
were silent.

**The cause is the package.** `packaging/arch/dmzd.tmpfiles` (installed as `/usr/lib/tmpfiles.d/dmzd.conf`, by the Debian and RPM packages too) had
`d /etc/dmz/ha 0700 root root -`. A tmpfiles `d` line also resets the mode and owner of a directory that exists, and `systemd-tmpfiles-setup.service`
applies it at every boot, before systemd-networkd starts (pacman's tmpfiles hook applies it at a package transaction too). So every reboot of a
paired node put `/etc/dmz/ha` back to 0700 root:root, whatever the apply had made it; both field nodes had the wrong mode, not only the one that
got a manual copy. The PKGBUILD, `debian/rules` and the RPM spec (`install -d -m700`, `%attr(0700,root,root)`) said the same, and `bootstrap --join`,
`dmzctl secret` and `secret migrate` created a missing `/etc/dmz/ha` with 0700 (the join made it 0755 for the HA secret and the sync key).

Field workaround used until the fixed package is installed: an override `/etc/tmpfiles.d/dmzd.conf` with `d /etc/dmz/ha 0750 root systemd-network -`
(a file in /etc/tmpfiles.d replaces the package's file of the same name). With the fixed package, remove it (docs/admin/FIELD-OPERATIONS.md section 12).

## Expected

An apply on a node with the overlay leaves `/etc/dmz/ha` traversable by systemd-network every time, and the doctor reports, before any reboot,
a key that networkd cannot read.

## Reproduction

A paired node with the overlay: `chmod 0700 /etc/dmz/ha`; `dmzctl apply` (no change reported), `dmzctl doctor` (no finding); reboot.

## Where in the code

`internal/apply/component.go` `linkOverlayKey`: when the key file already has the pair key's bytes it returns before `MkdirMode("/etc/dmz/ha",
0o750)` and the chown, so the directory is fixed only when the key is (re)written. The doctor has no check of the key's readability.

## Fix and test

Fixed on the branch, in four parts:

1. **The package** (R-SEC-41, amended): `/etc/dmz/ha` is 0750 root:systemd-network in every package (tmpfiles line `d /etc/dmz/ha 0750 root
   systemd-network -`, PKGBUILD and `debian/rules` `install -d -m750`, RPM `%dir %attr(0750,root,systemd-network)`); the other secret directories stay
   0700 root, and every secret file in `/etc/dmz/ha` stays 0600 root. The tools that create a missing secret directory (`bootstrap --join`, `dmzctl
   secret`, `secret migrate`, `secretfiles.Write`) use `secretfiles.DirMode`/`PrepareDir`, so `/etc/dmz/ha` is made 0750 there too (the join now
   treats the HA secret and the sync key as secret files: it made their directory 0755). Tests: TestSecretDirs_RSEC41_HADirTraversableByNetworkd
   (reads the tmpfiles file, the PKGBUILD, `debian/rules` and the spec; fails on 2.0.37), TestPrepareDir_RSEC41_HADirIsTraversableByNetworkd,
   TestMigrate_RSEC41_MovesAndRewrites (now expects 0750 for `/etc/dmz/ha`).
2. **The apply** (R-APPLY-61): every apply with the HA overlay active puts `/etc/dmz/ha` at 0750 root:systemd-network and `wgha0.key` at 0640
   root:systemd-network even when the key's bytes are unchanged, and the same for `/etc/dmz/admin` and the admin overlay keys (which had the same
   exposure: an existing key's mode was never checked); one change line per correction, none when nothing was wrong (`apply.NetworkdKeyAccess`).
   Tests: TestNetworkdKeys_RAPPLY61_ApplyCorrectsAccessEveryTime (the field case: key right, directory 0700 root:root; fails on 2.0.37: no change and
   the directory stays 0700), TestNetworkdKeys_RAPPLY61_NoOwnerWithoutTheGroup.
3. **The doctor** (R-DOC-10; owner, 2026-11-30: "We shold check for this during doctor."): `ha.overlay-key` and `admin.key <iface>` are defects when
   systemd-network cannot read the key, checked per path component for its uid and groups (owner, group or other class); `ha.overlay` is a defect
   when the paired overlay's interface is missing; a tmpfiles line in effect that resets `/etc/dmz/ha` to anything but 0750 root systemd-network is a
   defect. Each names the fix (`dmzctl apply`, the chown/chmod, `networkctl reload`, `systemctl restart dmz-ha-overlay-endpoint.service`). No alert
   id (doctor lines, as `ha.secret`). Tests: TestDoctor_RDOC10_NetworkdMustReadTheOverlayKeys, TestDoctor_RDOC10_UnpairedOverlayIsNotChecked.
4. **`dmzctl ha status`** (R-SW-13, the ha-guard contract 3.3): with the hold off the guard's `reason` is why the last hold ended; it is printed as
   `hold       off (ended: <reason>)`, so "sync bound (60 s) reached, still waiting for kea" no longer reads as a current wait. Test:
   TestStatusShared_RSW13_HoldOffSaysTheHoldEnded.

Also: the overlay wait of the Kea and conntrackd drop-ins writes one line to the unit's journal when it gives up (`dmz: the HA overlay wgha0 has no
address ... after 60 s (interface missing or down: journalctl -b -u systemd-networkd, dmzctl doctor)`), R-SW-43, TestOverlayUnits_RSW43_Report80_WaitSaysWhy.
No golden changed (the drop-ins are rendered only for a paired overlay, which no golden is).

## Related decisions

None.
