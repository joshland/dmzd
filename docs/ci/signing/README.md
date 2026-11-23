# Package signing

How dmzd release packages are signed and verified, who holds which key, and what is needed to run it. The steps are in [PLAN.md](PLAN.md); the release
flow they plug into is [../RELEASING.md](../RELEASING.md).

## The model

Two jobs, two keys. A **human key** authorizes a release and never leaves your laptop. A **CI key** signs the unattended testing channel and is replaced
every 90 days. Both are certified by one **master key**, so a client trusts a single fingerprint and everything below it can change.

| Key | Lives | Signs | Lifetime |
|---|---|---|---|
| **master** | encrypted master store, off the daily keyring; backup offline | other keys only (certifies them) | no expiry |
| **release** (subkey of master) | your laptop's keyring, passphrase-locked | stable packages, rpms, tarballs, `SHA256SUMS` | 2 years |
| **ci** (own key, certified by master) | org secret `DMZD_CI_GPG_KEY` | `dmzd-testing` packages | 120 days, rotated every 90 |
| **registry** | Forgejo, per owner | every Arch package and the pacman db (Forgejo signs what it is sent), apt `Release`, rpm `repomd.xml` | managed by Forgejo; certified by the master (below, Q-PKG-7) |

Two channels follow from that:

- **stable**: a release tag builds a draft, you sign the draft with the release key (`sign-release.sh`), you Publish. `publish.yml` verifies your signature
  against the fingerprint pinned in the org secret `DMZD_RELEASE_FPR` and refuses anything else. CI cannot authorize a stable release.
- **testing**: every push to `master` is built, signed by the CI key and uploaded to the registry repository `dmzd-testing`, with no human step. Its key is
  certified by the master (so clients with the keyring trust it) but fails the stable check by design.

A client of the Arch registry (stable and testing) checks Forgejo's signature on each package and on the database; that key is certified by the master (next section). Your release signature on each package (the `.sig`) lives in the generic registry and on the release assets, not in the Arch registry. A client sees on stable: your release signature (rpm `gpgcheck`, the generic `.sig`) and the registry's signature on the
repository (`DatabaseRequired`, `repo_gpgcheck`, apt `Signed-By`). apt signs repository metadata, not each `.deb`; the debs are covered by the signed `SHA256SUMS`.

## The Forgejo registry key

Forgejo's Arch registry signs every package and its database with its own repository key (fingerprint `22D333108EE6BE1EA7A4A4214480564A7CB251A9`, public key at
`<forgejo>/api/packages/Firewallers/arch/repository.key`). It rejects a bare `.sig` upload (HTTP 400), so `release.sh` sends only the package there. The master
certifies the registry key, so the keyring carries a certified copy and a client needs no manual `lsign` for it (decision: [Q-PKG-7](../../decision/Q-PKG-7.md)).

Certify it (once, and again if Forgejo ever makes a new key), with the master store unlocked:

1. Fetch `repository.key`, then check its fingerprint independently first (the Forgejo web page of the package registry, or a second download over another path).
2. `gpg --homedir <master home> --import repository.key`
3. `gpg --homedir <master home> -u <master fingerprint> --quick-sign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9`
4. `gpg --homedir <master home> --armor --export 22D333108EE6BE1EA7A4A4214480564A7CB251A9 > packaging/keys/forgejo-repo-certified.asc` (public only)
5. Merge: the block of `forgejo-repo-certified.asc` follows the master, release and CI blocks in `packaging/keys/dmzd-keyring.asc` (keep it importable with `gpg --import`).
   Do NOT add the registry key to `dmzd-trusted`: it is valid only through the master's certificate. `dmzd-trusted` is `MASTER:5:` (ownertrust 5 = full; 4 is marginal and pacman refuses it).
6. Bump `pkgver` in `packaging/arch-keyring/PKGBUILD` to the date, commit, release as in PLAN.md section 2.

Check what the registry serves (any machine, no key needed; the key must be imported to verify):

    curl -fsSLO <forgejo>/api/packages/Firewallers/arch/dmzd/x86_64/dmzd-VERSION-1-x86_64.pkg.tar.zst
    curl -fsSLO <forgejo>/api/packages/Firewallers/arch/dmzd/x86_64/dmzd-VERSION-1-x86_64.pkg.tar.zst.sig
    curl -fsSLO <forgejo>/api/packages/Firewallers/arch/dmzd/x86_64/dmzd.db.sig ; curl -fsSLO <forgejo>/api/packages/Firewallers/arch/dmzd/x86_64/dmzd.db
    gpg --verify dmzd-VERSION-1-x86_64.pkg.tar.zst.sig dmzd-VERSION-1-x86_64.pkg.tar.zst
    gpg --verify dmzd.db.sig dmzd.db

The consequence of this model: a client trusts what a compromised registry signs with that key. The independent guarantee is the stable release signature on the
draft's assets, which `publish.yml` checks.

Clients: after `pacman-key --populate dmzd` (the `dmzd-keyring` install script runs it) the repository needs no manual `lsign`. The first install, before the keyring is
present, still needs the manual steps of PLAN.md section 4.

## Requirements

Your laptop (the only place stable is signed):

- GnuPG 2.2 or newer (tested with 2.4), `curl`, `python3`, `git`, and `rpmsign` (package `rpm-tools` or `rpm`) if a release has rpms
- Encrypted storage for the master store (a LUKS volume or an encrypted disk image), plus two offline backup places, apart from each other
- A Forgejo token with `write:repository`, in `DMZD_RELEASE_TOKEN` when you sign. Setting the CI secret from a script also needs org-secret write access;
  the web UI does the same by hand.

Forgejo and CI:

- Org secrets `DMZD_RELEASE_FPR` (the master's primary fingerprint), `DMZD_CI_GPG_KEY` (base64 secret key) and the existing `DMZD_RELEASE_TOKEN`
- The `docker` runner label and the pinned Arch container (it has `gnupg`; the workflows add it explicitly anyway)
- **Protected `v*` tags**. The workflow and its scripts run from the tagged commit, so whoever can push a tag can change what the check does. The
  signature protects the registries from a stolen CI; tag protection protects the check itself.
- A Forgejo that lets a token download a **draft's** attachments (`sign-release.sh` relies on it; unverified, see below)

Clients: pacman with `pacman-key` (the `dmzd-keyring` package), apt or dnf later (see Open points).

## What is here

| File | What |
|---|---|
| [PLAN.md](PLAN.md) | the steps: one-time setup, every release, every quarter, client install, trouble |
| `../../tools/dmzd-keygen.sh` | one-time key ceremony (master, release subkey, first CI key, revocation certificate) |
| `../../tools/dmzd-ci-rotate.sh` | the quarterly CI key replacement |
| `../../packaging/ci/sign-release.sh` | your per-release signing step, on the laptop |
| `../../packaging/ci/verify-signed.sh` | the stable check, run by `publish.yml` and by `sign-release.sh` |
| `../../.forgejo/workflows/testing.yml` | the unattended testing channel |
| `../../packaging/arch-keyring/`, `../../packaging/keys/` | the `dmzd-keyring` package and the public key files it ships |

## Assumptions and limits

- **Keys on a laptop, not a token.** The release subkey is passphrase-locked in your daily keyring (set a short gpg-agent cache, see PLAN.md). If the laptop
  is compromised while it is unlocked, someone can sign a release; the master, kept off the daily keyring, survives and revokes the subkey. A hardware token
  can replace the subkey later (`keytocard`) with no change to anything else.
- The master is needed four times a year, for the CI rotation. It is unlocked only then.
- A rotated CI key reaches testing users through a stable `dmzd-keyring` release, so a rotation is timed around a release (PLAN.md).
- Testing packages signed by a lapsed key stop installing once it expires; the next push to `master` replaces them.

## Not yet verified

Checked with throwaway keys: key generation, CI rotation, signing, and the verifier, including a tampered package, a missing signature, a missing
`SHA256SUMS.asc`, a wrong pin and a package signed only by the CI key; `release.sh attach` and the draft download against a fake server.

Needs your systems: signing with your real keyring, `rpmsign`, a token downloading a draft's attachments, whether the registry signs the database as expected (`curl` and `gpg --verify`, above), `makepkg` on `dmzd-keyring`, the first `testing` run.

Open points: debs and rpms are signed and covered by `SHA256SUMS.asc` but `release.sh` does not yet upload them to Forgejo's Debian and RPM registries (what
apt and dnf would use); a deb and an rpm `dmzd-keyring` follow the Arch pattern. This is infrastructure, not behaviour, so it has no `R-` requirement ids.
