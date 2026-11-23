#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Release helper for the Forgejo workflows (release.yml, publish.yml). Run it where python3, curl, git and sha256sum exist (the workflows use the Arch container).
#
#   release.sh [--dry-run] notes   TAG                 release notes from the commit log since the previous tag (stdout)
#   release.sh [--dry-run] draft   TAG DIR             create or refresh the DRAFT release for TAG and attach every file of DIR (DIR holds SHA256SUMS)
#   release.sh [--dry-run] fetch   TAG DIR             download a PUBLISHED release's assets into DIR and verify them against SHA256SUMS
#                                                      (ALLOW_DRAFT=1: a DRAFT's assets, for packaging/ci/sign-release.sh)
#   release.sh [--dry-run] attach  TAG DIR             attach DIR's files to the existing DRAFT (notes untouched; no checkout needed), as the signer does
#   release.sh [--dry-run] registry TAG DIR            upload DIR's files to the generic registry and the Arch packages to the Arch registry
#   release.sh             summary TAG DIR             the pacman.conf and curl lines (to $GITHUB_STEP_SUMMARY too)
#
# Environment:  DMZD_RELEASE_TOKEN (never in argv or logs: curl reads it from a mode 0600 config file), FORGEJO_URL (https://git.ashbyte.com),
#   GITHUB_REPOSITORY or REPO (Firewallers/dmzd), CURL (the curl to run: tests inject a fake), ARCH_REPO (registry repository name, dmzd),
#   REPLACE_ASSETS=1 / REPLACE_PACKAGES=1 (replace a same-named file that differs; default: refuse; REPLACE_ASSETS=all also replaces a same-size one), GIT_CHECKS=1 (draft: clean tree, tag = HEAD),
#   ARCH_ONLY=1 (registry: skip the generic registry; the testing channel uses it with ARCH_REPO=dmzd-testing).
# --dry-run prints every write it would make with the token masked; with no token it makes no network call at all, with one it only reads.
# The script never deletes a release; it deletes a file only with a REPLACE_* flag, and only one with the name it is about to upload.
set -eu
umask 077
DRY=0
if [ "${1:-}" = "--dry-run" ]; then DRY=1; shift; fi
cmd=${1:-}; [ $# -gt 0 ] && shift
FORGEJO_URL=${FORGEJO_URL:-https://git.ashbyte.com}
REPO=${GITHUB_REPOSITORY:-${REPO:-Firewallers/dmzd}}
OWNER=${REPO%%/*}
CURL=${CURL:-curl}
ARCH_REPO=${ARCH_REPO:-dmzd}
GENERIC_PACKAGE=${GENERIC_PACKAGE:-dmzd}
HERE=$(cd "$(dirname "$0")" && pwd)
API="$FORGEJO_URL/api/v1/repos/$REPO"
PKG="$FORGEJO_URL/api/packages/$OWNER"
# The Arch registry's upload path is the part of the Forgejo API this script could not verify against a live server (docs/ci/FORGEJO-SETUP.md): override it here.
ARCH_UPLOAD_URL=${ARCH_UPLOAD_URL:-$PKG/arch/$ARCH_REPO}

die() { echo "release.sh: $*" >&2; exit 1; }
log() { echo "release.sh: $*"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CFG="$TMP/curl.conf"; BODY="$TMP/body"
if [ -n "${DMZD_RELEASE_TOKEN:-}" ]; then
  # the token reaches curl through a config file, not the command line (argv is visible to every process on the box)
  printf 'header = "Authorization: token %s"\n' "$DMZD_RELEASE_TOKEN" > "$CFG"
else
  : > "$CFG"
fi
HAVE_TOKEN=0; [ -n "${DMZD_RELEASE_TOKEN:-}" ] && HAVE_TOKEN=1
[ "$DRY" = 1 ] || [ "$HAVE_TOKEN" = 1 ] || die "DMZD_RELEASE_TOKEN is not set"

# call METHOD URL [curl args...]: runs curl, leaves the body in $BODY, sets $CODE. Writes (not GET) are only printed in a dry run.
call() {
  m=$1; u=$2; shift 2
  if [ "$m" != GET ] && [ "$DRY" = 1 ]; then
    echo "DRY-RUN $m $u  (Authorization: token ****)"; : > "$BODY"; CODE=201; return 0
  fi
  if [ "$m" = GET ] && [ "$DRY" = 1 ] && [ "$HAVE_TOKEN" = 0 ]; then : > "$BODY"; CODE=404; return 0; fi
  CODE=$("$CURL" -sS -K "$CFG" -o "$BODY" -w '%{http_code}' -X "$m" "$@" "$u") || die "curl failed: $m $u"
}
json() { python3 -c "$1" "${2:-$BODY}"; }   # json 'python expression over d' [file]

tag_args() {
  TAG=${1:-}; [ -n "$TAG" ] || die "usage: release.sh $cmd TAG ..."
  case "$TAG" in "${TAG_PREFIX:-}"v[0-9]*) ;; *) die "tag '$TAG' is not ${TAG_PREFIX:-}vX.Y.Z" ;; esac
  VERSION=${TAG#"${TAG_PREFIX:-}"v}
}

find_release() {  # sets REL_ID, REL_DRAFT ('' when none) by walking the release pages
  REL_ID=""; REL_DRAFT=""; page=1
  while [ "$page" -le 20 ]; do
    call GET "$API/releases?per_page=50&page=$page"
    [ "$CODE" = 200 ] || { [ "$CODE" = 404 ] && return 0; die "listing releases: HTTP $CODE"; }
    out=$(python3 - "$BODY" "$TAG" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if not d: print("END"); sys.exit()
for r in d:
    if r["tag_name"] == sys.argv[2]:
        print("%s %s" % (r["id"], "draft" if r["draft"] else "published")); sys.exit()
print("MORE")
PY
)
    case "$out" in
      END) return 0 ;;
      MORE) page=$((page + 1)) ;;
      *) REL_ID=${out% *}; REL_DRAFT=${out#* }; return 0 ;;
    esac
  done
}

sums_ok() { (cd "$1" && sha256sum -c SHA256SUMS >/dev/null) || die "$1: SHA256SUMS does not match the files"; }

attach_dir() {  # attaches every file of $dir to release $REL_ID (sizes decide 'same'; a changed file needs REPLACE_ASSETS=1)
  if [ "$DRY" = 1 ] && [ "$REL_ID" = 0 ]; then : > "$TMP/assets"; else
    call GET "$API/releases/$REL_ID/assets"; [ "$CODE" = 200 ] || die "listing assets: HTTP $CODE"
    python3 - "$BODY" > "$TMP/assets" <<'PY'
import json, sys
for a in json.load(open(sys.argv[1])): print(a["id"], a["size"], a["name"])
PY
  fi
  for f in $(ls "$dir"); do
    [ -f "$dir/$f" ] || continue
    size=$(wc -c < "$dir/$f" | tr -d ' ')
    have=$(awk -v n="$f" '$3 == n { print $1 " " $2 }' "$TMP/assets")
    if [ -n "$have" ]; then
      if [ "${have#* }" = "$size" ] && [ "${REPLACE_ASSETS:-}" != all ]; then log "ok: $f is attached already"; continue; fi
      [ -n "${REPLACE_ASSETS:-}" ] || die "$f is attached with another size (${have#* } bytes, now $size): refusing; REPLACE_ASSETS=1 replaces it"
      call DELETE "$API/releases/$REL_ID/assets/${have% *}"; [ "$CODE" = 204 ] || [ "$DRY" = 1 ] || die "deleting $f: HTTP $CODE"
    fi
    log "attaching $f ($size bytes)"
    call POST "$API/releases/$REL_ID/assets?name=$f" -F "attachment=@$dir/$f"
    [ "$CODE" = 201 ] || die "attaching $f: HTTP $CODE: $(head -c 300 "$BODY")"
  done
}


case "$cmd" in
notes)
  tag_args "$@"
  # TAG_PREFIX=webbs- (R-WEB-27): the notes of an out-of-cycle dmzd-webbs release run from the previous webbs tag, else from the previous full release
  prev=$(git describe --tags --abbrev=0 --match "${TAG_PREFIX:-}v*" "$TAG^" 2>/dev/null || true)
  [ -n "$prev" ] || prev=$(git describe --tags --abbrev=0 --match 'v*' "$TAG^" 2>/dev/null || true)
  if [ -n "${TAG_PREFIX:-}" ]; then echo "dmzd-webbs $VERSION"; else echo "dmzd $VERSION"; fi; echo
  if [ -n "$prev" ]; then echo "Changes since $prev:"; range="$prev..$TAG"; else echo "Changes:"; range="$TAG"; fi
  echo
  git log --no-merges --pretty='- %s (%h)' "$range" | head -200
  echo
  if [ -n "${TAG_PREFIX:-}" ]; then echo "An out-of-cycle release of dmzd-webbs only (the Arch package and SHA256SUMS): nothing else changed in it. Check SHA256SUMS, then pacman -U the package."
  else echo "Files: SHA256SUMS lists every file below; the Arch packages are also in the registry after this release is published."; fi
  ;;

draft)
  tag_args "$@"; dir=${2:-}; [ -d "$dir" ] || die "usage: release.sh draft TAG DIR"
  [ -f "$dir/SHA256SUMS" ] || die "$dir/SHA256SUMS is missing"
  if [ -n "${GIT_CHECKS:-}" ]; then "$HERE/check-tag.sh" "$TAG" --git; else "$HERE/check-tag.sh" "$TAG"; fi
  sums_ok "$dir"
  find_release
  pre=false; case "${TAG#"${TAG_PREFIX:-}"}" in *-*) pre=true ;; esac
  "$0" notes "$TAG" > "$TMP/notes.md" 2>/dev/null || printf 'dmzd %s\n' "$VERSION" > "$TMP/notes.md"
  python3 - "$TMP/notes.md" "$TAG" "$pre" "${GITHUB_SHA:-}" > "$TMP/release.json" <<'PY'
import json, sys
body = open(sys.argv[1]).read()
d = {"tag_name": sys.argv[2], "name": sys.argv[2], "body": body, "draft": True, "prerelease": sys.argv[3] == "true"}
if sys.argv[4]: d["target_commitish"] = sys.argv[4]
print(json.dumps(d))
PY
  if [ -z "$REL_ID" ]; then
    log "no release for $TAG: creating a DRAFT"
    call POST "$API/releases" -H 'Content-Type: application/json' --data-binary "@$TMP/release.json"
    [ "$CODE" = 201 ] || die "creating the draft: HTTP $CODE: $(head -c 300 "$BODY")"
    if [ "$DRY" = 1 ]; then REL_ID=0; else REL_ID=$(json 'import json,sys; print(json.load(open(sys.argv[1]))["id"])'); fi
  elif [ "$REL_DRAFT" = draft ]; then
    log "draft $REL_ID exists: refreshing its notes"
    call PATCH "$API/releases/$REL_ID" -H 'Content-Type: application/json' --data-binary "@$TMP/release.json"
    [ "$CODE" = 200 ] || die "refreshing the draft: HTTP $CODE: $(head -c 300 "$BODY")"
  else
    die "a PUBLISHED release for $TAG exists: refusing to touch it"
  fi
  attach_dir
  log "draft release $TAG is ready for review (nothing is public until it is published)"
  ;;

attach)
  tag_args "$@"; dir=${2:-}; [ -d "$dir" ] || die "usage: release.sh attach TAG DIR"
  [ -f "$dir/SHA256SUMS" ] || die "$dir/SHA256SUMS is missing"
  sums_ok "$dir"
  find_release
  [ -n "$REL_ID" ] || die "no release for $TAG"
  [ "$REL_DRAFT" = draft ] || die "the release for $TAG is PUBLISHED: refusing to touch it"
  attach_dir
  log "the draft $TAG now holds the files of $dir (notes untouched)"
  ;;

fetch)
  tag_args "$@"; dir=${2:-}; [ -n "$dir" ] || die "usage: release.sh fetch TAG DIR"
  mkdir -p "$dir"
  call GET "$API/releases/tags/$TAG"
  [ "$CODE" = 200 ] || die "no release for $TAG (HTTP $CODE)"
  python3 - "$BODY" "${ALLOW_DRAFT:-}" > "$TMP/list" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if r["draft"] and not sys.argv[2]: print("DRAFT"); sys.exit()
for a in r["assets"]: print(a["name"], a["browser_download_url"])
PY
  [ "$(head -1 "$TMP/list")" != DRAFT ] || die "$TAG is still a draft: publish it first"
  [ -s "$TMP/list" ] || die "$TAG has no assets"
  while read -r name url; do
    log "downloading $name"
    code=$("$CURL" -sS -L -K "$CFG" -o "$dir/$name" -w '%{http_code}' "$url") || die "curl failed: $name"
    [ "$code" = 200 ] || die "downloading $name: HTTP $code"
  done < "$TMP/list"
  [ -f "$dir/SHA256SUMS" ] || die "the release has no SHA256SUMS asset"
  sums_ok "$dir"
  log "all assets match SHA256SUMS"
  ;;

registry)
  tag_args "$@"; dir=${2:-}; [ -d "$dir" ] || die "usage: release.sh registry TAG DIR"
  [ -f "$dir/SHA256SUMS" ] || die "$dir/SHA256SUMS is missing"
  sums_ok "$dir"
  for f in $(ls "$dir"); do
    [ -f "$dir/$f" ] || continue
    if [ -z "${ARCH_ONLY:-}" ]; then
      u="$PKG/generic/$GENERIC_PACKAGE/$VERSION/$f"
      call PUT "$u" --upload-file "$dir/$f"
      case "$CODE" in
        200|201) log "generic: uploaded $f" ;;
        409)
          got="$TMP/there"
          call GET "$u" -L; [ "$DRY" = 1 ] && { log "generic: $f exists (dry run)"; continue; }
          cp "$BODY" "$got"
          if cmp -s "$got" "$dir/$f"; then log "generic: $f is there already, identical"
          elif [ -n "${REPLACE_PACKAGES:-}" ]; then
            call DELETE "$u"; call PUT "$u" --upload-file "$dir/$f"; log "generic: replaced $f"
          else die "generic: $f exists with different content: refusing; REPLACE_PACKAGES=1 replaces it"; fi ;;
        *) die "generic: uploading $f: HTTP $CODE: $(head -c 300 "$BODY")" ;;
      esac
    fi
    # Only the package goes to the Arch registry (Q-PKG-7). Forgejo unpacks every upload there as a package (a bare .sig is HTTP 400
    # "not supported compression") and signs the package and the database with its own repository key. The .sig stays in generic and the release assets.
    case "$f" in
      *.pkg.tar.zst)
        call PUT "$ARCH_UPLOAD_URL" --upload-file "$dir/$f"
        case "$CODE" in
          200|201) log "arch: uploaded $f (Forgejo signs it with its repository key)" ;;
          409) log "arch: $f exists already: skipped (the registry does not replace a version; delete it by hand to upload again)" ;;
          *) die "arch: uploading $f: HTTP $CODE: $(head -c 300 "$BODY") (the upload path is unverified: set ARCH_UPLOAD_URL)" ;;
        esac ;;
    esac
  done
  ;;

summary)
  tag_args "$@"; dir=${2:-}; [ -d "$dir" ] || die "usage: release.sh summary TAG DIR"
  host=${FORGEJO_URL#*://}
  {
    echo "## dmzd $VERSION"; echo
    echo "### Arch (pacman.conf)"; echo
    echo '```'
    echo "[firewallers]"
    echo "SigLevel = Required DatabaseOptional   # after trusting the registry key (docs/ci/FORGEJO-SETUP.md); Optional TrustAll skips the check"
    echo "Server = $FORGEJO_URL/api/packages/$OWNER/arch/$ARCH_REPO/\$arch"
    echo '```'; echo
    echo "### Downloads"; echo
    echo '```'
    for f in $(ls "$dir"); do
      [ -f "$dir/$f" ] || continue
      echo "curl -LO $FORGEJO_URL/$REPO/releases/download/$TAG/$f"
    done
    echo '```'; echo
    echo "Generic registry: \`$FORGEJO_URL/api/packages/$OWNER/generic/$GENERIC_PACKAGE/$VERSION/<file>\` (host $host)."
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  ;;

*) sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
