#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The pacman trust model, negative and positive, in a throwaway pacman root (docs/ci/signing/README.md, Q-PKG-7). Hermetic: no network, no root, no real keyring.
#   1. a package signed by an UNTRUSTED key (and an unsigned one, and a tampered one) is rejected with SigLevel Required
#   2. a package signed by a "registry" key is rejected until the keyring populate path has run, then accepted: the key is trusted only through the
#      "master" certification (the master is in the trusted file as MASTER:5:, the registry key is not), exactly as dmzd-keyring does it
#   3. the REAL packaging/keys files populate to the same result: Forgejo's registry key 22D3...51A9 becomes fully valid through the master's certificate
#      while it is not in dmzd-trusted, and the dmzd-keyring install script runs `pacman-key --populate dmzd`
# Runs as an ordinary user: `unshare -r` gives pacman a fake root, the root, db, cache and gpg dir are scratch. Exit 77 (skip) when pacman, pacman-key, gpg,
# zstd or user namespaces are missing. Usage: tests/signing_negative.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for t in pacman pacman-key gpg zstd tar unshare pacman-conf; do
  command -v "$t" >/dev/null 2>&1 || { echo "signing_negative: skip: $t is not installed"; exit 77; }
done
if [ -z "${SIGNING_NEGATIVE_INNER:-}" ]; then
  unshare -r true >/dev/null 2>&1 || { echo "signing_negative: skip: user namespaces are not available"; exit 77; }
  S=$(mktemp -d "${TMPDIR:-/tmp}/sn.XXXXXX")
  trap 'rm -rf "$S"' EXIT
  SIGNING_NEGATIVE_INNER=1 SN_DIR=$S SN_ROOT=$ROOT unshare -r "$0"
  rc=$?
  exit $rc
fi

S=$SN_DIR; ROOT=$SN_ROOT
fail=0
pass() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
quiet() { "$@" >>"${SN_LOG:-/dev/null}" 2>&1; }
stop_agents() { for h in "$S"/*/ "$S"/*/gpg/ "$S"/*/*/gpg/; do [ -d "$h" ] && gpgconf --homedir "${h%/}" --kill all >/dev/null 2>&1 || true; done; }
trap stop_agents EXIT

genkey() {   # genkey HOME UID -> prints the fingerprint
  mkdir -p "$1"; chmod 700 "$1"
  gpg --homedir "$1" --batch --passphrase '' --quick-gen-key "$2" ed25519 cert,sign never >/dev/null 2>&1
  gpg --homedir "$1" --batch --with-colons --list-keys "$2" | awk -F: '$1 == "fpr" { print $10; exit }'
}

MH=$S/master; RH=$S/registry; UH=$S/untrusted
MASTER=$(genkey "$MH" "sn master <m@example.invalid>")
REG=$(genkey "$RH" "sn registry <r@example.invalid>")
UNT=$(genkey "$UH" "sn untrusted <u@example.invalid>")
# the master certifies the registry key (the same act as docs/ci/signing/README.md "The Forgejo registry key")
gpg --homedir "$RH" --batch --armor --export "$REG" | gpg --homedir "$MH" --batch --import >/dev/null 2>&1
gpg --homedir "$MH" --batch --yes --quick-sign-key "$REG" >/dev/null 2>&1
# the keyring as the package ships it: master and certified registry key, only the master in the trusted file
KR=$S/keyrings; mkdir -p "$KR"
gpg --homedir "$MH" --batch --export "$MASTER" "$REG" > "$KR/snd.gpg"
printf '%s:5:\n' "$MASTER" > "$KR/snd-trusted"

# a hand-made package (a pkg.tar.zst with a .PKGINFO), optionally signed
mkpkg() {   # mkpkg NAME KEYHOME|-   -> $S/pkgs/NAME-1-1-any.pkg.tar.zst[.sig]
  d=$S/build-$1; mkdir -p "$d" "$S/pkgs"
  printf 'pkgname = %s\npkgbase = %s\npkgver = 1-1\npkgdesc = test\nurl = https://example.invalid\nbuilddate = 1\npackager = t\nsize = 1\narch = any\nlicense = GPL-2.0-only\n' "$1" "$1" > "$d/.PKGINFO"
  tar -C "$d" --zstd -cf "$S/pkgs/$1-1-1-any.pkg.tar.zst" .PKGINFO
  if [ "$2" != - ]; then gpg --homedir "$2" --batch --detach-sign -o "$S/pkgs/$1-1-1-any.pkg.tar.zst.sig" "$S/pkgs/$1-1-1-any.pkg.tar.zst"; fi
}

# a pacman root: newroot NAME -> sets $PR (root), $PC (config); SigLevel Required, as the stable and testing channels run
newroot() {
  PR=$S/root-$1; PC=$S/pacman-$1.conf
  mkdir -p "$PR/var/lib/pacman" "$PR/etc" "$PR/gpg" "$S/cache-$1" "$S/hooks"
  cat > "$PC" <<EOF
[options]
RootDir = $PR
DBPath = $PR/var/lib/pacman
CacheDir = $S/cache-$1
LogFile = $PR/pacman.log
GPGDir = $PR/gpg
HookDir = $S/hooks
Architecture = any
SigLevel = Required DatabaseOptional
LocalFileSigLevel = Required
EOF
  if [ ! -d "$S/gpg-template" ]; then
    quiet pacman-key --config "$PC" --init || { echo "signing_negative: pacman-key --init failed"; exit 1; }
    gpgconf --homedir "$PR/gpg" --kill all >/dev/null 2>&1 || true
    cp -a "$PR/gpg" "$S/gpg-template"
  else
    rmdir "$PR/gpg"; cp -a "$S/gpg-template" "$PR/gpg"
  fi
}
install_pkg() {   # install_pkg ROOTNAME NAME -> pacman -U, status in $?, output in $S/out
  pacman --config "$PC" --noconfirm --noscriptlet --noprogressbar -U "$S/pkgs/$2-1-1-any.pkg.tar.zst" > "$S/out" 2>&1
}
installed() { pacman --config "$PC" -Q "$1" >/dev/null 2>&1; }

mkpkg signed-untrusted "$UH"
mkpkg unsigned -
mkpkg signed-registry "$RH"
mkpkg tampered "$RH"
printf 'x' >> "$S/pkgs/tampered-1-1-any.pkg.tar.zst"        # the .sig no longer matches

# --- 1 and 2: the synthetic chain
newroot a
quiet pacman-key --config "$PC" --populate-from "$KR" --populate snd || { echo "signing_negative: populate failed"; exit 1; }
if install_pkg a signed-untrusted; then bad "package signed by an untrusted key was INSTALLED"; else
  if installed signed-untrusted; then bad "untrusted-key package is in the db"; else pass "untrusted key rejected ($(grep -m1 -i -E 'signature|trust|key' "$S/out" | sed 's/^error: //'))"; fi; fi
if install_pkg a unsigned; then bad "unsigned package was INSTALLED"; else pass "unsigned package rejected ($(grep -m1 -i -E 'signature|missing' "$S/out" | sed 's/^error: //'))"; fi
if install_pkg a tampered; then bad "tampered package was INSTALLED"; else pass "tampered package rejected ($(grep -m1 -i -E 'signature|corrupt|invalid' "$S/out" | sed 's/^error: //'))"; fi
if install_pkg a signed-registry; then
  installed signed-registry && pass "package signed by the master-certified registry key installed after populate" || bad "installed but not in the db"
else bad "registry-signed package rejected after populate: $(cat "$S/out")"; fi

# the same package before the populate path: no trust yet, so it must be refused
newroot b
if install_pkg b signed-registry; then bad "registry-signed package installed with NO populate (trust from nowhere)"; else pass "registry-signed package rejected before the keyring is populated"; fi
# the master certifies the registry key but is only MARGINALLY trusted (ownertrust 4): one marginal path is not enough for pacman, so it is refused
newroot c
cp "$KR/snd.gpg" "$KR/marg.gpg"; printf '%s:4:\n' "$MASTER" > "$KR/marg-trusted"
quiet pacman-key --config "$PC" --populate-from "$KR" --populate marg || true
if install_pkg c signed-registry; then bad "a package under a marginally trusted master was accepted"; else pass "marginal trust (ownertrust 4) in the master is refused, as docs/ci/signing/README.md says"; fi

# --- 3: the real keyring files
newroot d
REAL=$S/realkr; mkdir -p "$REAL"
cp "$ROOT/packaging/keys/dmzd-keyring.asc" "$S/dmzd-keyring.asc"
gpg --homedir "$S/realimport" --batch --import "$S/dmzd-keyring.asc" >/dev/null 2>&1 || { mkdir -p "$S/realimport"; chmod 700 "$S/realimport"; gpg --homedir "$S/realimport" --batch --import "$S/dmzd-keyring.asc" >/dev/null 2>&1; }
gpg --homedir "$S/realimport" --batch --export > "$REAL/dmzd.gpg"           # the binary form pacman-key reads, as the package installs it
cp "$ROOT/packaging/keys/dmzd-trusted" "$REAL/dmzd-trusted"
: > "$REAL/dmzd-revoked"
grep -q 'pacman-key --populate dmzd' "$ROOT/packaging/arch-keyring/dmzd-keyring.install" && pass "the dmzd-keyring install script runs: pacman-key --populate dmzd" || bad "install script does not populate"
quiet pacman-key --config "$PC" --populate-from "$REAL" --populate dmzd || bad "populate of the real keyring failed"
RFPR=22D333108EE6BE1EA7A4A4214480564A7CB251A9
if grep -q "^$RFPR" "$ROOT/packaging/keys/dmzd-trusted"; then bad "the registry key is in dmzd-trusted (must be valid only through the master)"; else pass "the registry key is not in dmzd-trusted"; fi
val=$(gpg --homedir "$PR/gpg" --batch --with-colons --list-keys "$RFPR" 2>/dev/null | awk -F: '$1 == "pub" { print $2; exit }')
if [ "$val" = f ] || [ "$val" = u ]; then pass "registry key $RFPR is fully valid (validity '$val') through the master's certification"; else bad "registry key validity is '$val' (want f)"; fi
mval=$(gpg --homedir "$PR/gpg" --batch --with-colons --list-keys E9FF47BC0B1C2A699DC179B866880E418BC31AE3 2>/dev/null | awk -F: '$1 == "pub" { print $2; exit }')
if [ "$mval" = f ] || [ "$mval" = u ]; then pass "master key is fully valid (validity '$mval')"; else bad "master validity is '$mval'"; fi

[ "$fail" = 0 ] && echo "signing_negative: all checks passed" || echo "signing_negative: FAILED"
exit "$fail"
