---
id: Q-PKG-9
title: "dmzd on Debian 13: a third supported family, and its DNS, AppArmor and channel"
status: decided
raised: 2026-12-15
decided: 2026-12-15
decider: owner
blocks: []
spec: [docs/spec/apply.md, docs/install/INSTALL-OTHER.md]
related: [Q-PKG-1, Q-PKG-6, Q-FED-1, Q-FED-3, Q-FED-5]
superseded_by:
kind:
---

# Q-PKG-9: dmzd on Debian 13: a third supported family, and its DNS, AppArmor and channel

Decision: Debian 13 amd64; dnsdist forward-only for now; AppArmor profile complain then enforce; daemon debs in dmzd-testing; ha add by hand.

## Question

The owner asked (2026-12-15) for "a deb repository and a script to setup debian to take packages from us", and answered "also the daemon"
when asked whether the repository carries only `dmzd-tools` and `dmzd-witness`. The apply refuses Debian today (R-APPLY-3: Arch and Fedora),
so dmzd on Debian is a third family in `internal/distro`, as Fedora became one under Q-FED-1. Five points need the owner's choice.

## Context

- **Built already:** the Forgejo apt registry, distribution `dmzd-testing` (tools and witness from every push, `testing.yml`); the setup script
  `tools/dmzd-setup-debian.sh` (a3de2924); the daemon `.deb`s build in `debian:trixie` (`packages.yml` run 1717, `packaging/debian/`) but are not
  published. The other-distro note of 2026-11-14 ("later, not today") is what this answer ends.
- **The work, as for Fedora:** a Debian row in `internal/distro` (apt: `dpkg-query` for what is missing, `apt-get install -y`; the Debian names of
  `packaging/deps.tsv`; the networkd package; Kea's control-socket directory; `/etc/dnsdist/dnsdist.conf`; strongSwan in `/etc`), R-APPLY-3's text,
  `host check` and the takeover on Debian (ifupdown and NetworkManager handed over to networkd, as Q-FED-4 did for NetworkManager), a
  `debian-testing` and `debian-install` CI pair like `fedora-testing`/`fedora-install`, and the local bed and a rig proof.
- **Facts to confirm on a Debian 13 box** (the rig being set up now): which package holds systemd-networkd, the directory Debian's Kea accepts
  for its control socket, and whether Debian's own AppArmor profiles for Kea and dnsdist allow the files dmzd renders and the Kea hook
  `/usr/share/kea/scripts/kea-leaselink`.

## Options

1. **Which releases.** (A) Debian 13 (trixie), amd64; Ubuntu later. (B) Debian 13 and 12. (C) Debian 13 and Ubuntu 24.04 together.
2. **DNS.** Debian 13 ships Knot Resolver 5.7, not 6 (`check-deps.sh` in run 1717: `knot-resolver6 MISSING`). (A) dnsdist forwarding to the
   upstream servers, no Knot Resolver, as on Fedora (`DnsForwardOnly`, Q-FED-3). (B) Knot Resolver 6 from CZ.NIC's own apt repository: full DNS,
   but a third-party source on the firewall. (C) Knot Resolver 5.7 from Debian itself (added 2026-12-15 on the owner's question "can Knot 5.7 be
   used in the same way"): the same role (loopback backend on 127.0.0.1@5301 behind dnsdist, R-DNS-20) from Debian's own package, written in 5.x's
   Lua: `net.listen('127.0.0.1', 5301)`, the health name through the `hints` module, `policy.FORWARD` for forward mode, `trust_anchors.remove('.')`
   for `dnssec: off`, `log_level('notice')`. The difference is the tooling around it: a second renderer (`/etc/knot-resolver/kresd.conf`, its own
   goldens) chosen by the family as R-DNS-31 chooses forward-only; the unit is `kresd@1.service`, not `knot-resolver.service`; there is no
   `kresctl`, so no `kresctl validate` step before the restart (a bad file is caught only when kresd fails to start), and `dmzctl dns stats` and
   `dns flush` go through kresd's control socket (`stats.list()`, `cache.clear()`) instead. Full DNSSEC-validating recursion as on Arch, one trust
   path (Debian), more code to keep: two Knot renderers until Debian ships 6.
3. **AppArmor** (owner, earlier: "We will start supportin apt/deb and we want to comply with apparmor"). (A) a `dmzd-apparmor` profile for the
   daemon, shipped in complain mode, enforce once a single node and a pair pass with it, as SELinux went on Fedora (R-SEC-49). (B) unconfined at
   first, the profile later. (C) enforce from the start.
4. **Channel.** (A) the daemon `.deb`s into the same registry: `dmzd-testing` on every push, built and install-tested in `debian:trixie` (the Kea
   hook links the build machine's glibc), the release distribution `dmzd` from the first release; the registry's key signs the index (Q-PKG-6 A).
   (B) a separate distribution per Debian release (`dmzd-trixie-testing`).
5. **`dmzctl ha add` on Debian.** (A) as on Fedora: the second box is set up by hand until it is built. (B) build the apt path of `ha add` now.

## Recommendation

1A, 2A, 3A, 4A, 5A: the Fedora path, one release at a time, with the least new surface; AppArmor is a goal with a measured start, as SELinux
was. 2B only if full DNS on Debian matters more than one trust path.

## Decision

Decided (owner, 2026-12-15), in two answers:

- "q-pkg-9: 1A; 2 - can Knot 5.7 be used in the same way; 3a; 4a; 5a"
- On question 2, after option C was added: "use 2A only for now."

1A Debian 13 amd64; 2A dnsdist forward-only, no Knot Resolver, as on Fedora ("for now": 2B or 2C stays a later decision); 3A a `dmzd-apparmor`
profile in complain mode, enforced once a single node and a pair pass; 4A the daemon `.deb`s in `dmzd-testing`; 5A `ha add` by hand on Debian.

## Actions

- [ ] The Debian row of `internal/distro`, R-APPLY-3 and the tests (`TestDetect_RAPPLY3_Table` and the rest).
- [ ] The takeover and `host check` on Debian (networkd, ifupdown).
- [ ] `debian-testing` and `debian-install` in `testing.yml`; the daemon in INSTALL-OTHER.md.
- [ ] The AppArmor part as decided.
- [ ] A single node on the local bed with a Debian 13 image, then the rig.
