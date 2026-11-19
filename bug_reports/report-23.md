# report-23: the RPM and Debian packages install no systemd unit, no dmzd-webbs and fewer docs than the Arch package

- **Status:** open
- **Found:** 2026-11-18, owner, listing of `dmzd-1.40.30-1.el9.x86_64.rpm` (bsdtar), checked against `packaging/rpm/dmzd.spec`, `packaging/debian/{rules,control.in}` and `packaging/arch/PKGBUILD`.
- **Area:** packaging (rpm, deb)
- **Requirements:** docs/INSTALL.md (the install steps that enable the daemon), Q-PKG-4 (dmzd-tools split), R-WEB-27 (dmzd-webbs release). No R-id covers deb/rpm contents yet.
- **Severity:** medium: a package built from the spec installs the binaries and the Kea hook but cannot start `dmzd` or the client watcher with systemd, and has no first-run web tool.

## What happens

The el9 rpm lists the binaries, the hook (`/usr/share/kea/scripts/kea-leaselink`), the `/etc/dmz` directories, a tmpfiles file and README.md. The Arch package also installs `/usr/lib/systemd/system/dmzd.service` and `dmz-client-watch@.service` (from `packaging/arch/`), `INSTALL.md` and `OBSERVABILITY.md`, and builds `dmzd-webbs`. `grep` for `dmzd.service`, `unitdir` and `systemd/system` in the spec, `debian/rules`, `debian/control.in` and `debian/dmzd.postinst` finds nothing. The spec and the Debian files have no `dmzd-webbs` package.

## Expected

Each of the four targets (Debian trixie, Ubuntu noble, Fedora 43, CentOS/EL9) gets packages equivalent to Arch: `dmzd` with its two units (installed, not enabled), the docs, `dmzd-tools`, `dmzd-features`, and an optional `dmzd-webbs`. Scriptlets reload systemd. A test checks the spec and the Debian files list the same units and packages as the PKGBUILD.

## Reproduction

`bsdtar -tvf` on a built rpm, or read the spec and rules.

## Where in the code

`packaging/rpm/dmzd.spec` (`%files`, `%install`), `packaging/debian/rules`, `control.in`, `dmzd.postinst`; reference: `packaging/arch/PKGBUILD` `package_dmzd`, `package_dmzd-webbs`.

## Fix and test

Not started. Test first: a Python or Go test that compares the unit and package lists of the three packagings. Real builds are by the package workflows on the docker runner.

## Related decisions

Q-PKG-4, Q-PKG-5 (the hook licence); the deb/rpm signing and repository work is a separate decision record.
