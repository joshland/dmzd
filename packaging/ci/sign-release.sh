#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Sign a DRAFT release with the OWNER's release key, on the owner's machine:  sign-release.sh [--yes] TAG [DIR]   (TAG: vX.Y.Z or webbs-vX.Y.Z)
#
# This is the manual step between `release` (which leaves the draft) and Publish. CI never holds this key. What it does:
#   1. downloads the draft's files into DIR and checks them against the draft's SHA256SUMS
#   2. shows the file list and asks you to confirm (--yes skips the question)
#   3. signs: every Arch package (FILE.sig, what pacman checks), every rpm (rpmsign: dnf gpgcheck), every tarball (FILE.sig)
#      debs are not signed one by one: apt trusts the signed repository metadata, which the registry signs
#   4. rewrites SHA256SUMS over everything (signatures included) and signs it: SHA256SUMS.asc. publish.yml refuses to fill a registry without it
#   5. runs the same check publish.yml will run (verify-signed.sh), then attaches the result to the draft (release.sh attach)
# Then review the draft and Publish.
#
# Environment (all required except where noted):
#   DMZD_SIGN_KEY      the release SIGNING SUBKEY, e.g. the fingerprint printed by tools/dmzd-keygen.sh (a "!" is added so gpg uses exactly that subkey)
#   DMZD_RELEASE_FPR   the PRIMARY key fingerprint: the same value as the org secret of that name (verify-signed.sh pins it)
#   DMZD_RELEASE_TOKEN a Forgejo token with write:repository (release.sh reads it; never in argv)
#   SKIP_RPM=1         (1, yes or true; 0, no, false or unset signs them) do not sign rpms (use when rpmsign is not installed and the draft has no rpm, or you accept unsigned rpms)
#   SIGN_OFFLINE=1     DIR already holds the files and SHA256SUMS: no download and no upload (tests, and a dry look at what would be signed)
#   KEYFILE            public key file for the check (default packaging/keys/dmzd-keyring.asc); GPG the gpg binary
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
GPG=${GPG:-gpg}
YES=0
if [ "${1:-}" = "--yes" ]; then YES=1; shift; fi
TAG=${1:-}; [ -n "$TAG" ] || { sed -n '4,25p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
# webbs-vX.Y.Z is the out-of-cycle dmzd-webbs release (R-WEB-27): the same flow; release.sh needs TAG_PREFIX to accept the tag
case "$TAG" in
  v[0-9]*) ;;
  webbs-v[0-9]*) export TAG_PREFIX=webbs- ;;
  *) echo "sign-release: tag '$TAG' is not vX.Y.Z or webbs-vX.Y.Z" >&2; exit 1 ;;
esac
die() { echo "sign-release: $*" >&2; exit 1; }
log() { echo "sign-release: $*"; }

[ -n "${DMZD_SIGN_KEY:-}" ] || die "DMZD_SIGN_KEY is not set (the release signing subkey's fingerprint)"
[ -n "${DMZD_RELEASE_FPR:-}" ] || die "DMZD_RELEASE_FPR is not set (the primary key's fingerprint, the pin publish.yml uses)"
KEY=$DMZD_SIGN_KEY; case "$KEY" in *!) ;; *) KEY="$KEY!" ;; esac
OFFLINE=${SIGN_OFFLINE:-}
[ -n "$OFFLINE" ] || [ -n "${DMZD_RELEASE_TOKEN:-}" ] || die "DMZD_RELEASE_TOKEN is not set"

DIR=${2:-${TMPDIR:-/tmp}/dmzd-sign-$TAG}
if [ -z "$OFFLINE" ]; then
  [ ! -e "$DIR" ] || [ -z "$(ls -A "$DIR" 2>/dev/null)" ] || die "$DIR is not empty: remove it, or pass another DIR"
  ALLOW_DRAFT=1 "$HERE/release.sh" fetch "$TAG" "$DIR"
fi
[ -f "$DIR/SHA256SUMS" ] || die "$DIR/SHA256SUMS is missing"
(cd "$DIR" && sha256sum -c SHA256SUMS >/dev/null) || die "the files do not match the draft's SHA256SUMS: not signing"

# a re-run starts from the unsigned set of signatures: old FILE.sig and SHA256SUMS.asc are replaced
rm -f "$DIR"/*.sig "$DIR/SHA256SUMS.asc"

# the question: what is about to be signed, with this key
echo
echo "About to sign $TAG with key $KEY (primary $DMZD_RELEASE_FPR):"
(cd "$DIR" && for f in *; do [ -f "$f" ] && case "$f" in SHA256SUMS*) ;; *) printf '  %s  %s\n' "$(sha256sum "$f" | cut -c1-16)" "$f" ;; esac; done)
echo
if [ "$YES" != 1 ]; then
  printf 'Sign these files? [y/N] '
  read -r ans || ans=n
  case "$ans" in y|Y|yes) ;; *) die "not confirmed" ;; esac
fi

cd "$DIR"
signed=0
for f in *; do
  [ -f "$f" ] || continue
  case "$f" in
    *.sig|SHA256SUMS|SHA256SUMS.asc) ;;
    *.pkg.tar.*|*.tar.gz)
      "$GPG" --batch --yes --detach-sign -u "$KEY" -o "$f.sig" "$f" || die "signing $f failed"
      log "signed $f"; signed=$((signed + 1)) ;;
    *.rpm)
      case "${SKIP_RPM:-}" in ""|0|no|false) ;; *) skip_rpm=1 ;; esac
      if [ -n "${skip_rpm:-}" ]; then log "SKIP_RPM: $f left unsigned"; continue; fi
      command -v rpmsign >/dev/null 2>&1 || die "rpmsign is not installed (needed for $f); install it, or SKIP_RPM=1 to leave rpms unsigned"
      rpmsign --delsign "$f" >/dev/null 2>&1 || true   # idempotent re-runs: drop an earlier signature first (an unsigned rpm may complain; that is fine)
      rpmsign --define "_gpg_name $KEY" --addsign "$f" || die "rpmsign failed on $f"
      log "signed $f (rpm)"; signed=$((signed + 1)) ;;
  esac
done
[ "$signed" -gt 0 ] || die "nothing to sign in $DIR"

# SHA256SUMS over everything but itself and its signature: same recipe as gather.sh (names only, C order)
ls | grep -v -e '^SHA256SUMS$' -e '^SHA256SUMS.asc$' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
"$GPG" --batch --yes --armor --detach-sign -u "$KEY" -o SHA256SUMS.asc SHA256SUMS || die "signing SHA256SUMS failed"
log "signed SHA256SUMS"
cd - >/dev/null

# the test publish.yml will apply, run here first
KEYFILE=${KEYFILE:-$HERE/../keys/dmzd-keyring.asc}
"$HERE/verify-signed.sh" "$DIR" "$KEYFILE"

if [ -n "$OFFLINE" ]; then log "SIGN_OFFLINE: signed in $DIR, nothing uploaded"; exit 0; fi
REPLACE_ASSETS=all "$HERE/release.sh" attach "$TAG" "$DIR"
log "done: review the draft in Releases, then Publish"
