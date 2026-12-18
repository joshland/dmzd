#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Install what web UI development on dmzd needs on an Arch Linux workstation (owner, 2026-12-17), then check each tool runs.
# The pages it serves: the API's /ui/ (internal/api/ui, run by cmd/dmzd-uidemo) and dmzd-webbs (internal/webbs).
#
#   chromium                 headless Chrome: screenshots and the DevTools protocol, so a look can be checked without a desktop
#                            (chromium --headless --screenshot=out.png --window-size=1280,900 http://HOST:PORT/ui/)
#   nodejs, npm              `node --check` on the page scripts (app.js, form.js); npm only for a tool a task asks for
#   python-websocket-client  drives headless Chrome over the DevTools protocol from Python (log in, click a tab, wait, screenshot)
#   go, staticcheck          build and check (make check)
#   python                   tools/specgate.py and the test helpers
#   woff2                    woff2_info, to inspect a bundled font (internal/api/ui/fonts)
#   imagemagick              compare two screenshots (compare -metric AE a.png b.png diff.png)
#
# Usage: tools/ui-arch-dev.sh          install (asks for sudo) and check
#        tools/ui-arch-dev.sh --check  only check what is there
set -euo pipefail

PKGS=(chromium nodejs npm python-websocket-client go staticcheck python woff2 imagemagick)

if [[ ! -f /etc/arch-release ]]; then
  echo "ui-arch-dev: this is not Arch Linux; install the same tools with the system's own packages" >&2
  exit 1
fi

if [[ "${1:-}" != "--check" ]]; then
  sudo pacman -S --needed --noconfirm "${PKGS[@]}"
fi

fail=0
check() { # name, command...
  local name=$1; shift
  if out=$("$@" 2>&1 | head -1); then
    printf '  ok    %-24s %s\n' "$name" "$out"
  else
    printf '  MISSING %-22s (pacman -S %s)\n' "$name" "$name"; fail=1
  fi
}
echo "ui-arch-dev: tools"
check chromium chromium --version
check nodejs node --version
check npm npm --version
check python-websocket-client python3 -c 'import websocket; print("websocket-client", websocket.__version__)'
check go go version
check staticcheck staticcheck -version
check python python3 --version
check woff2 sh -c 'command -v woff2_info'
check imagemagick magick -version

# A real headless run: render a page with a script and read its result, so a missing library or sandbox problem shows here and not mid-task.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
printf '<!doctype html><title>t</title><p id=p>no</p><script>document.getElementById("p").textContent="headless ok"</script>\n' > "$tmp/t.html"
if chromium --headless --disable-gpu --no-first-run --dump-dom "file://$tmp/t.html" 2>/dev/null | grep -q "headless ok"; then
  echo "  ok    headless chromium runs a page's script"
else
  echo "  FAIL  headless chromium did not run the test page"; fail=1
fi
exit $fail
