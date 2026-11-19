# Signing plan

The model and the requirements are in [README.md](README.md). Times are rough.

## 1. One-time setup (about an hour)

1. Make the keys, on the laptop, into a folder on the encrypted volume:

       tools/dmzd-keygen.sh /mnt/secure/dmzd-keys you@example.com

   It asks for a passphrase for the master and one for the release subkey, and prints the master fingerprint. It writes the master store (`home/`), the
   public files, a revocation certificate for the master, and `fingerprints.txt`.
2. Back up `secret/master.asc` and `secret/master-revoke.asc` to two offline places, apart from each other.
3. Import only the release subkey into your daily keyring: `gpg --import secret/release-subkeys.asc`. `gpg -K` must show the master as `sec#` (stub).
   Set a short cache in `~/.gnupg/gpg-agent.conf`: `default-cache-ttl 300` and `max-cache-ttl 900`.
4. Commit the public files: `cp public/dmzd-keyring.asc public/dmzd-trusted packaging/keys/`.
5. Org secrets (Forgejo Org > Settings > Actions > Secrets): `DMZD_RELEASE_FPR` = the master fingerprint, `DMZD_CI_GPG_KEY` = `secret/ci.key.b64`.
6. Delete `secret/release-subkeys.asc`, `secret/ci.key.b64` and `secret/master.asc` from the output folder. Leave `home/` (the master store) where it is, encrypted.
7. Publish the master fingerprint outside this repository: your site, the README, the release notes.
8. Turn on protected `v*` tags, if not already on.
9. Put a quarterly reminder in your calendar (section 3), starting 75 days out.

## 2. Every release (about 5 minutes)

1. Tag and push. Wait until `release` is completely green, including `draft-more`.
2. Sign the draft:

       export DMZD_RELEASE_FPR=<master fingerprint>
       export DMZD_SIGN_KEY=<release subkey fingerprint>     # both in fingerprints.txt
       export DMZD_RELEASE_TOKEN=<your Forgejo token>
       packaging/ci/sign-release.sh vX.Y.Z

   It downloads the draft, checks it against `SHA256SUMS`, lists what it will sign and asks. Enter the subkey passphrase. It signs the packages, rpms,
   tarballs and a rewritten `SHA256SUMS`, runs the same check as CI, and uploads the result to the draft. Safe to run again.
3. Review the draft and Publish. `publish` verifies your signature first; an unsigned release stops there with a message.

## 3. Every quarter: replace the CI key (about 20 minutes)

The CI key lives 120 days and is replaced every 90, so there is a 30-day overlap. Order matters: the new key must reach users in a keyring **before** CI
signs with it.

1. Unlock the master store (open the encrypted volume). Run:

       tools/dmzd-ci-rotate.sh /mnt/secure/dmzd-keys/home /mnt/secure/dmzd-rot-$(date +%Y%m%d)

   It makes the new CI key, certifies it with the master (asks for the master passphrase) and writes the public key file plus the new secret.
2. `cp <out>/public/dmzd-keyring.asc <out>/public/dmzd-revoked packaging/keys/`, bump `pkgver` in `packaging/arch-keyring/PKGBUILD` to today's date, commit.
3. Cut a stable release as in section 2. It carries the new `dmzd-keyring`; testing users get it with `pacman -Syu`.
4. When that release is published, set the org secret `DMZD_CI_GPG_KEY` to the contents of `<out>/secret/ci.key.b64`, delete the file, close the volume.
5. The next push to `master` is signed by the new key. The old key lapses on its own within 30 days. Revoke it early only if it leaked:
   `tools/dmzd-ci-rotate.sh --revoke <old fingerprint> ...`, then steps 2 to 4.

If you forget: `testing.yml` warns when the CI key has fewer than 14 days left, and fails once it has expired (gpg will not sign with an expired key). Stable
is never affected.

## 4. Clients

**Arch.** Once, from `packaging/keys/` after comparing the fingerprint with the one you published:

    pacman-key --add dmzd-keyring.asc
    pacman-key --lsign-key <master fingerprint>
    # add the [firewallers] section from the release's job summary, then:
    pacman -Sy dmzd-keyring          # its install script runs: pacman-key --populate dmzd

After that the keyring is a normal package and a rotation arrives as an update. For an install image, put `dmzd.gpg`, `dmzd-trusted` and `dmzd-revoked` into
`/usr/share/pacman/keyrings/` and run `pacman-key --populate dmzd` when the image is built; installed firewalls then need no manual step. The testing channel
is a second section (`[firewallers-testing]`, printed in the `testing` job summary). Keep `SigLevel = Required DatabaseOptional` until you have checked that
your Forgejo signs the database (README.md shows how).

**Debian, Ubuntu, Fedora, CentOS.** Until `release.sh` uploads to the Debian and RPM registries, verify a download with `gpg --verify SHA256SUMS.asc SHA256SUMS`
and `sha256sum -c SHA256SUMS`.

## 4a. The Forgejo registry key

The Arch registry signs packages and its database with Forgejo's own key, which you certify with the master (steps and verification commands: README.md, "The
Forgejo registry key"). Short form: check the fingerprint independently, import `repository.key` into the master store, `--quick-sign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9`
with the master, export it to `packaging/keys/forgejo-repo-certified.asc`, merge it into `packaging/keys/dmzd-keyring.asc`, bump the keyring `pkgver`, release (section 2).
Clients then run `pacman-key --populate dmzd` (done by the keyring package) and need no manual `lsign` of the registry key; `dmzd-trusted` stays `MASTER:5:`.

## 5. Trouble

| Symptom | Cause and fix |
|---|---|
| `publish` says `SHA256SUMS.asc is missing` | sign the draft (section 2) |
| `not by the pinned release key` | the org secret `DMZD_RELEASE_FPR` and the signing key disagree: use the release subkey of the right master |
| release subkey expires, or the laptop is lost | from the master store add a new signing subkey (`gpg --edit-key`, `addkey`), export the public key into `packaging/keys/`, set `DMZD_SIGN_KEY`, publish `dmzd-keyring`. The master fingerprint does not change. Lost laptop: also revoke the old subkey |
| CI key leaked | section 3, step 5, now |
| master compromised | publish `master-revoke.asc`, start again with new keys and a new fingerprint. This is why the master stays off the daily keyring |
