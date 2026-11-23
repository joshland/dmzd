#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replace the CI testing key (every 90 days, docs/ci/signing/PLAN.md):
#   tools/dmzd-ci-rotate.sh [--passphrase-file FILE] [--revoke OLDFPR]... MASTERHOME OUTDIR [EMAIL]
#
# MASTERHOME is the master store that tools/dmzd-keygen.sh left (a GnuPG home holding the master and the earlier CI keys). OUTDIR must not exist.
# It makes a new CI key (120 days, no passphrase), certifies it with the master (asks for the master's passphrase), and revokes each --revoke key.
# Writes under OUTDIR:
#   public/dmzd-keyring.asc   every public key in the store (master, current and earlier CI keys, with their revocations): commit to packaging/keys/
#   public/dmzd-revoked       fingerprints of every revoked key in the store: commit to packaging/keys/
#   secret/ci.key.b64         the NEW ci secret key, base64: set the org secret DMZD_CI_GPG_KEY, then delete this file
# It changes MASTERHOME (the new key and the revocations are stored there): back that up as you do the rest.
set -eu
umask 077
PASSFILE=""; REVOKE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --passphrase-file) PASSFILE=${2:?--passphrase-file FILE}; shift 2 ;;
    --revoke) REVOKE="$REVOKE ${2:?--revoke FPR}"; shift 2 ;;
    *) break ;;
  esac
done
HOME_DIR=${1:?usage: $0 [--passphrase-file FILE] [--revoke OLDFPR]... MASTERHOME OUTDIR [EMAIL]}
OUT=${2:?usage: $0 ... MASTERHOME OUTDIR [EMAIL]}
EMAIL=${3:-joshua@ashbyte.com}
GPG=${GPG:-gpg}
die() { echo "dmzd-ci-rotate: $*" >&2; exit 1; }
[ -d "$HOME_DIR" ] || die "$HOME_DIR is not a directory"
[ ! -e "$OUT" ] || die "$OUT exists"
mkdir -p "$OUT/public" "$OUT/secret"; chmod 700 "$OUT" "$OUT/secret"
GNUPGHOME=$HOME_DIR; export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true' EXIT
pass_args=""; [ -z "$PASSFILE" ] || pass_args="--pinentry-mode loopback --passphrase-file $PASSFILE"
# shellcheck disable=SC2086
g() { "$GPG" --batch --yes $pass_args "$@"; }

MASTER=$("$GPG" --batch --with-colons --fingerprint 'dmzd release master' | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$MASTER" ] || die "no 'dmzd release master' key in $HOME_DIR"
"$GPG" --batch --with-colons --list-secret-keys "$MASTER" | grep -q '^sec:' || die "the master's secret key is not in $HOME_DIR (a stub or a public-only store)"

uid="dmzd CI testing $(date -u +%Y%m%d) <$EMAIL>"
echo "== new CI key: $uid (120 days)"
NEW=$("$GPG" --batch --yes --pinentry-mode loopback --passphrase '' --status-fd 1 --quick-generate-key "$uid" ed25519 sign 120d 2>/dev/null | awk '$2 == "KEY_CREATED" { print $4 }')
[ -n "$NEW" ] || die "new key not found"
g -u "$MASTER" --quick-sign-key "$NEW"

for old in $REVOKE; do
  [ "$old" != "$NEW" ] && [ "$old" != "$MASTER" ] || die "refusing to revoke $old"
  echo "== revoking $old"
  # a revocation certificate for the old key, imported into the store (the old CI key has no passphrase; answers: yes, reason 2 = superseded, no text, yes)
  printf 'y\n2\n\ny\n' | "$GPG" --no-tty --yes --pinentry-mode loopback --passphrase '' --command-fd 0 --output "$OUT/rev-$old.asc" --gen-revoke "$old" >/dev/null 2>&1 \
    || die "no revocation certificate for $old (is it a key from this store?)"
  "$GPG" --batch --import "$OUT/rev-$old.asc" 2>/dev/null
  rm -f "$OUT/rev-$old.asc"
done

# every dmzd key in the store, revocations included; the revoked list from the keys gpg marks revoked
"$GPG" --batch --armor --export > "$OUT/public/dmzd-keyring.asc"
"$GPG" --batch --with-colons --list-keys | awk -F: '$1 == "pub" && $2 == "r" { want = 1; next } want && $1 == "fpr" { print $10; want = 0 }' > "$OUT/public/dmzd-revoked"
g --export-secret-keys "$NEW" | base64 -w0 > "$OUT/secret/ci.key.b64"; echo >> "$OUT/secret/ci.key.b64"

cat <<MSG

New CI key: $NEW  (expires in 120 days)
Next (docs/ci/signing/PLAN.md, "Every quarter"):
  1. cp $OUT/public/dmzd-keyring.asc $OUT/public/dmzd-revoked packaging/keys/ ; bump pkgver in packaging/arch-keyring/PKGBUILD ; commit
  2. cut a stable release (it carries the new dmzd-keyring); users install it
  3. only then set the org secret DMZD_CI_GPG_KEY to the contents of $OUT/secret/ci.key.b64, and delete that file
  4. after a month, run this again with --revoke $NEW's predecessor
MSG
