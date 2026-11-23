#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Create the dmzd signing keys (docs/ci/signing/README.md):  tools/dmzd-keygen.sh OUTDIR [EMAIL]
#
# Run it ONCE, on a machine you trust. OUTDIR must not exist; it is created mode 0700. OUTDIR/home is the MASTER STORE: a GnuPG home that keeps
# the master and every CI key, and that tools/dmzd-ci-rotate.sh needs every quarter. Keep it on encrypted storage, apart from your daily keyring. Three keys come out:
#
#   master   primary key, certify-only, never expires. The root of trust: clients' keyrings trust THIS fingerprint. After the ceremony it lives
#            only in the offline backup. It signs nothing but other keys.
#   release  a signing SUBKEY of the master, 2 years. packaging/ci/sign-release.sh uses it; move it to a hardware token
#            (gpg --edit-key MASTER, keytocard) and keep no copy on disk.
#   ci       a separate key for the unattended testing channel, 120 days, no passphrase (CI needs it that way). The master certifies it, so
#            clients that trust the master trust it. Replaced every 90 days with tools/dmzd-ci-rotate.sh (docs/ci/signing/PLAN.md).
#
# What it writes under OUTDIR:
#   public/dmzd-keyring.asc     all public keys (master, release subkey, ci): copy to packaging/keys/ and commit
#   public/dmzd-trusted         the master's ownertrust line for pacman-key (packaging/keys/dmzd-trusted)
#   secret/master.asc           the master's secret key: OFFLINE backup only (two copies), then delete from this machine
#   secret/release-subkeys.asc  the secret SUBKEYS only (no master secret): import it where you sign, or keytocard it and delete
#   secret/ci.key.b64           the ci secret key, base64: paste it into the org secret DMZD_CI_GPG_KEY, then delete the file
#   secret/master-revoke.asc    revocation certificate for the master: keep it apart from the master
#   fingerprints.txt            what to set: DMZD_RELEASE_FPR (org secret and your shell) and DMZD_SIGN_KEY (your shell)
#
# The master and the release subkey ask for a passphrase through pinentry. --passphrase-file FILE (first argument) supplies one without asking,
# for tests only. It never prints a secret.
set -eu
umask 077
PASSFILE=""
if [ "${1:-}" = "--passphrase-file" ]; then PASSFILE=${2:?--passphrase-file FILE}; shift 2; fi
OUT=${1:?usage: $0 [--passphrase-file FILE] OUTDIR [EMAIL]}
EMAIL=${2:-joshua@ashbyte.com}
GPG=${GPG:-gpg}
die() { echo "dmzd-keygen: $*" >&2; exit 1; }
[ ! -e "$OUT" ] || die "$OUT exists: refusing to reuse a key directory"
mkdir -p "$OUT/public" "$OUT/secret" "$OUT/home"
chmod 700 "$OUT" "$OUT/home" "$OUT/secret"
GNUPGHOME=$OUT/home; export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true' EXIT

pass_args=""
if [ -n "$PASSFILE" ]; then pass_args="--pinentry-mode loopback --passphrase-file $PASSFILE"; fi
# shellcheck disable=SC2086
g() { "$GPG" --batch --yes $pass_args "$@"; }
fprof() { "$GPG" --batch --with-colons --fingerprint "$@" | awk -F: '$1 == "fpr" { print $10; exit }'; }

echo "== master (certify only)"
# shellcheck disable=SC2086
g --quick-generate-key "dmzd release master <$EMAIL>" ed25519 cert never
MASTER=$(fprof "dmzd release master <$EMAIL>")
[ -n "$MASTER" ] || die "master key not found after generation"

echo "== release signing subkey (2 years)"
g --quick-add-key "$MASTER" ed25519 sign 2y
# the signing subkey's own fingerprint: the fpr line that follows the sub line marked for signing (capability s)
RELEASE=$("$GPG" --batch --with-colons --fingerprint --list-keys "$MASTER" | awk -F: '$1 == "sub" && $12 ~ /s/ { want = 1; next } want && $1 == "fpr" { print $10; exit }')
[ -n "$RELEASE" ] || die "release subkey not found"

echo "== ci testing key (120 days, no passphrase, certified by the master)"
"$GPG" --batch --yes --pinentry-mode loopback --passphrase '' --quick-generate-key "dmzd CI testing <$EMAIL>" ed25519 sign 120d
CI=$(fprof "dmzd CI testing <$EMAIL>")
[ -n "$CI" ] || die "ci key not found"
g -u "$MASTER" --quick-sign-key "$CI"

echo "== exports"
"$GPG" --batch --armor --export "$MASTER" "$CI" > "$OUT/public/dmzd-keyring.asc"
# gpg ownertrust levels: 4 = MARGINAL, 5 = FULL, 6 = ultimate. pacman-key --populate needs FULL (:5:): with :4: the keys the master
# certifies (the ci key, the Forgejo registry key) are only marginal and pacman's default SigLevel refuses them (Q-PKG-7).
printf '%s:5:\n' "$MASTER" > "$OUT/public/dmzd-trusted"
g --armor --export-secret-keys "$MASTER" > "$OUT/secret/master.asc"
g --armor --export-secret-subkeys "$MASTER" > "$OUT/secret/release-subkeys.asc"
g --export-secret-keys "$CI" | base64 -w0 > "$OUT/secret/ci.key.b64"
echo >> "$OUT/secret/ci.key.b64"
# --gen-revoke asks questions: --command-fd answers them (reason 0 = no reason given, empty description, confirm); it cannot run with --batch
# shellcheck disable=SC2086
printf 'y\n0\n\ny\n' | "$GPG" --no-tty --yes $pass_args --command-fd 0 --output "$OUT/secret/master-revoke.asc" --gen-revoke "$MASTER" >/dev/null 2>&1 || echo "dmzd-keygen: WARNING: no revocation certificate written; make one with: gpg --gen-revoke $MASTER" >&2

{
  echo "# set these (org secrets for the first and third; your shell for the first two when you sign a release)"
  echo "DMZD_RELEASE_FPR=$MASTER"
  echo "DMZD_SIGN_KEY=$RELEASE"
  echo "# the CI testing key (a separate key certified by the master; not secret, for your records)"
  echo "DMZD_CI_FPR=$CI"
} > "$OUT/fingerprints.txt"

cat <<EOF

Done. Master fingerprint (publish it on your site, in the README and in the release notes):
  $MASTER

Next, by hand (docs/ci/signing/README.md has the details):
  1. cp $OUT/public/dmzd-keyring.asc $OUT/public/dmzd-trusted packaging/keys/   and commit them
  2. back up secret/master.asc and secret/master-revoke.asc to two OFFLINE places, apart from each other
  3. import the release subkey into your daily keyring (the master stays out of it):  gpg --import secret/release-subkeys.asc
  4. Forgejo org secrets:  DMZD_RELEASE_FPR = $MASTER    DMZD_CI_GPG_KEY = contents of secret/ci.key.b64
  5. move $OUT/home (the master store) to encrypted storage that is not your daily keyring, then delete secret/release-subkeys.asc, secret/ci.key.b64
     and secret/master.asc from $OUT (the backup copy of master.asc lives with the revocation certificate, offline)
EOF
