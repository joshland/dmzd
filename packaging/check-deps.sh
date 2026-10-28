#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Inside a build container (or any box of the distribution; needs network): ask the package manager whether every package name of this
# distribution's column of packaging/deps.tsv resolves. Prints "name  ok|MISSING"; always exits 0.
#   docker run --rm --entrypoint sh dmzd-pkg-debian packaging/check-deps.sh
here=$(dirname "$0")
. /etc/os-release
case "$ID" in
  arch) col=3 ;; debian) col=4 ;; ubuntu) col=5 ;; fedora) col=6 ;; centos|rhel|rocky|almalinux) col=7; ID=centos ;;
  *) echo "check-deps: unsupported distribution $ID"; exit 0 ;;
esac
case "$ID" in
  arch) pacman -Sy >/dev/null 2>&1 ;;
  debian|ubuntu) apt-get update >/dev/null 2>&1 ;;
esac
resolves() {
  case "$ID" in
    arch) pacman -Si "$1" >/dev/null 2>&1 ;;
    debian|ubuntu) apt-cache policy "$1" 2>/dev/null | grep -q 'Candidate: [^(]' ;;
    *) [ -n "$(dnf -q repoquery --whatprovides "$1" 2>/dev/null | head -n 1)" ] ;;
  esac
}
grep -v '^#' "$here/deps.tsv" | awk -F'\t' -v c="$col" 'NF>=c { n=split($c, a, " "); for (i=1;i<=n;i++) { s=a[i]; sub(/\?$/, "", s); if (s != "-" && s != "") print s } }' | sort -u |
while read -r name; do
  if resolves "$name"; then printf '%-28s ok\n' "$name"; else printf '%-28s MISSING\n' "$name"; fi
done
exit 0
