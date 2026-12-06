---
id: Q-PKG-6
title: "Signing releases: which key signs the Arch repository and the release files, and who holds it"
status: decided
raised: 2026-11-16
decided:
decider: owner
blocks: [installing 1.37.8 from pacman on the test nodes, the final public release]
spec: [dmzd:docs/ci/FORGEJO-SETUP.md section 8, dmzd:docs/ci/RELEASING.md]
related: [Q-PKG-4, Q-PKG-5]
kind: project
superseded_by:
---

# Q-PKG-6: Signing releases

## Question

The owner asked (2026-11-16) what is needed "to sign releases so I can install them directly from pacman". Which key signs the Arch repository, which signs the release files, and who holds each key?

## Context

- **The Arch registry already has a signing key.** `https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key` serves an OpenPGP key whose user id is "Firewallers (Arch Package signature only)". Primary fingerprint `22D333108EE6BE1EA7A4A4214480564A7CB251A9`, signing subkey `2D571B24BA982FBA4C6313261D621D5681891FC8`. Its creation time is 2026-11-16 20:44:40 UTC, the moment of the first request this session (a probe for the key). The key is created on first use, so the server, not dmzd, made it.
- Forgejo's Arch registry documents that an upload creates the package, a signature file and the database entry, and that the repository database is signed with that key. The server, not dmzd, signs the packages and the database.
- **Users trust the key once:** `pacman-key --add repository.key`, then `pacman-key --lsign-key <fingerprint>`, then `SigLevel = Required DatabaseOptional` in `/etc/pacman.conf` (FORGEJO-SETUP.md section 8). The fingerprint must reach users over a second channel (the release notes). The release script does not print it yet (`packaging/ci/release.sh` prints the `pacman.conf` lines only).
- **Not tested:** nothing is in the registry yet (`dmzd/x86_64/dmzd.db` returns 404), so the chain has not run end to end. It is proved by installing a published version on a clean Arch box.
- **Release files** (the tarballs and `SHA256SUMS`) are not signed. `SHA256SUMS` only proves that a file matches the checksum list, and the list comes from the same place as the file.

## Options

- **A. Use the registry's key as it is** (no new work on the server). Users trust it once; the release notes print the fingerprint; `release.sh` prints it too (a small change). Trust rests on the server, which holds the key.
- **B. Sign the release files as well** with an owner-held key: a detached signature `SHA256SUMS.asc` made on the owner's machine, attached by hand after each release. The private key never enters CI. The static tarballs can then be checked without pacman.
- **C. Own repository key:** the release workflow signs `repo-add` output with a key the owner holds (kept in a Forgejo secret, so CI can sign), and the packages are served from our own host, not the Forgejo registry. More control, more work, and a second place to run the repository.

## Recommendation

**A now, then B.** A is what the registry already does and what FORGEJO-SETUP.md describes; it needs one fingerprint in the release notes and one test install after publishing. B adds a signature the owner holds, for the files that pacman does not install. C only if the registry key must not sit with the server.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-pkg-6: for testing, we're using the repo key, for release, I ahve been running the sign-release.sh script."

Testing: the registry's key as it is (option A). Release: the owner signs the release files with tools/sign-release.sh on the owner's machine (option B); the key never enters CI. rpm signing follows Q-FED-5.

## Scope (owner, 2026-11-16)

The owner needs this for every format, not only Arch: "I will eventually need to figure out how to setup these keys for arch, deb and rpm. It might be a waste of time, but I need to figure this out." Today no deb or rpm package is published (the other-distro jobs fail, docs/ci/RELEASING.md), so the deb and rpm parts are for later: an apt repository needs a signed `Release` file (`signed-by=` in the source line), an rpm repository needs `gpgcheck=1` with a signed package or repodata, and each needs its own key or the same key in its own format.

Interim (owner, 2026-11-16: "Checksum only for right now."): installs from a release file check `SHA256SUMS` first (docs/install/INSTALL.md, "Until the packages are signed").

## Actions

- [ ] Owner: choose A, B or C (or A now and B later), and say whether the same key signs deb and rpm.
- [ ] deb and rpm: when a package for either is published, add its signing (apt `Release.gpg`, rpm `--addsign`) to this record.
- [ ] After 1.37.8 is published: install it on a clean Arch box with the steps of FORGEJO-SETUP.md section 8; record the result. Check that a `.sig` is served next to each package.
- [ ] Print the registry fingerprint in the release notes (`packaging/ci/release.sh`): a change that needs a push.
- [ ] If B: the owner's signing key, its fingerprint in the release notes, and a `SHA256SUMS.asc` attached by hand.
