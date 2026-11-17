#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check that a release directory was signed by the OWNER's release key:  verify-signed.sh DIR [PUBKEYFILE]
#
# Used by publish.yml (before anything reaches a registry) and by sign-release.sh (as its last self-check), so both sides run the same test.
#
# The pin is the PRIMARY key fingerprint in $DMZD_RELEASE_FPR. It lives in the org secret of the same name, NOT in this repository: someone who
# can push to the repository still cannot swap the key the check trusts. PUBKEYFILE (default packaging/keys/dmzd-keyring.asc) only carries the
# public key material; the fingerprint decides who is trusted, so a file with extra keys (the CI testing key) does not widen the trust.
#
# Passes only when ALL hold:
#   - SHA256SUMS.asc is a good signature over SHA256SUMS by a (sub)key of the pinned primary key (not expired, not revoked)
#   - every file in SHA256SUMS matches
#   - every *.pkg.tar.* and *.tar.gz has a FILE.sig, listed in SHA256SUMS, good and by the same pinned primary key
#     (a package signed only by the CI testing key does NOT pass)
set -eu
dir=${1:?usage: $0 DIR [PUBKEYFILE]}
HERE=$(cd "$(dirname "$0")" && pwd)
keyfile=${2:-$HERE/../keys/dmzd-keyring.asc}
GPG=${GPG:-gpg}
die() { echo "verify-signed: $*" >&2; exit 1; }

[ -d "$dir" ] || die "$dir is not a directory"
[ -f "$keyfile" ] || die "public key file $keyfile not found"
fpr=$(printf '%s' "${DMZD_RELEASE_FPR:-}" | tr -d ' ' | tr 'a-f' 'A-F')
case "$fpr" in
  *[!0-9A-F]*|"") die "DMZD_RELEASE_FPR is not set to a hex fingerprint (the org secret holds the PRIMARY key's 40 hex digits)" ;;
esac
[ "${#fpr}" -eq 40 ] || die "DMZD_RELEASE_FPR must be 40 hex digits, it has ${#fpr}"

H=$(mktemp -d); chmod 700 "$H"
trap 'gpgconf --homedir "$H" --kill all >/dev/null 2>&1 || true; rm -rf "$H"' EXIT
"$GPG" --homedir "$H" --batch --no-tty --quiet --import "$keyfile" 2>/dev/null || die "cannot import $keyfile"

# check_sig SIGFILE DATAFILE: good signature, by a key whose PRIMARY fingerprint is the pin
check_sig() {
  st=$("$GPG" --homedir "$H" --batch --no-tty --status-fd 1 --verify "$1" "$2" 2>/dev/null) || die "$1: not a good signature over $2"
  echo "$st" | grep -q '^\[GNUPG:\] GOODSIG ' || die "$1: no good signature"
  if echo "$st" | grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG) '; then die "$1: expired, revoked or bad signing key"; fi
  got=$(echo "$st" | awk '$2 == "VALIDSIG" { print $NF }')
  [ "$(echo "$got" | wc -l | tr -d ' ')" = 1 ] || die "$1: expected exactly one signature"
  [ "$got" = "$fpr" ] || die "$1: signed by $got, not by the pinned release key"
}

cd "$dir"
[ -f SHA256SUMS ] || die "SHA256SUMS is missing"
[ -f SHA256SUMS.asc ] || die "SHA256SUMS.asc is missing: the release was not signed (packaging/ci/sign-release.sh)"
check_sig SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS >/dev/null || die "SHA256SUMS does not match the files"

n=0
for f in *; do
  case "$f" in
    *.sig|SHA256SUMS|SHA256SUMS.asc) continue ;;
    *.pkg.tar.*|*.tar.gz) ;;
    *) continue ;;
  esac
  [ -f "$f.sig" ] || die "$f has no $f.sig"
  grep -q "  $f.sig\$" SHA256SUMS || die "$f.sig is not listed in SHA256SUMS"
  check_sig "$f.sig" "$f"
  n=$((n + 1))
done
echo "verify-signed: SHA256SUMS and $n file signature(s) are good, by primary key $fpr"
