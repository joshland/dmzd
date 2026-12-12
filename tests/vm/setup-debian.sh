#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# A Debian guest for the local KVM bed (tests/vm/README.md), once per machine; run tests/vm/setup.sh first (it unpacks qemu). No root.
# Debian's generic cloud image (DMZVM_DEBIAN_REL, default 13 "trixie") is downloaded from cloud.debian.org, its SHA512 is checked against the
# SHA512SUMS file beside it, and base-debian.qcow2 is built from it: qemu-guest-agent and openssh-server installed and enabled, nothing else.
# Use the image: python3 tests/vm/vm.py start NAME --base ~/.local/dmzvm/base-debian.qcow2 --fresh   (tests/vm/tz.py uses it)
# As for Fedora, the hash is checked, not the signature of the sums file (it comes over the same https as the image).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
D=${DMZVM_DIR:-$HOME/.local/dmzvm}
Q=$HOME/.local/qemu
REL=${DMZVM_DEBIAN_REL:-13}
CODENAME=${DMZVM_DEBIAN_CODENAME:-trixie}
URL=${DMZVM_DEBIAN_MIRROR:-https://cloud.debian.org/images/cloud}/$CODENAME/latest
IMG=debian-$REL-genericcloud-amd64.qcow2
[ -x "$Q/usr/bin/qemu-system-x86_64" ] || { echo "no qemu in $Q: run tests/vm/setup.sh first" >&2; exit 1; }
mkdir -p "$D/seed-debian" "$D/debian-dl"
[ -f "$D/base-debian.qcow2" ] && { echo "base-debian.qcow2 exists (delete it to rebuild)"; exit 0; }
echo "image: Debian $REL ($CODENAME), $IMG"
cd "$D/debian-dl"
curl -fsSL -o SHA512SUMS "$URL/SHA512SUMS"
[ -f "$IMG" ] || curl -fsSLO "$URL/$IMG"
WANT=$(awk -v f="$IMG" '$2 == f { print $1 }' SHA512SUMS)
[ -n "$WANT" ] || { echo "no SHA512 for $IMG in SHA512SUMS" >&2; exit 1; }
echo "$WANT  $IMG" | sha512sum -c -
cd "$D"

cat > "$D/seed-debian/meta-data" <<'X'
instance-id: dmzvm-debian-1
local-hostname: dmzvm-deb
X
cat > "$D/seed-debian/user-data" <<'X'
#cloud-config
ssh_pwauth: false
runcmd:
  - [sh, -c, "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y install qemu-guest-agent openssh-server && systemctl enable ssh qemu-guest-agent && echo 'seed ok' > /root/seed-done; sync; systemctl poweroff"]
X
: > "$D/seed-debian/vendor-data"
# its own port: the bed's seed server (setup.sh, flow.py) may already hold 8765, and a guest given the wrong seed runs the wrong setup
PORT=${DMZVM_DEBIAN_SEED_PORT:-8767}
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$D/seed-debian" > "$D/http-debian.log" 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null' EXIT
VM="python3 $HERE/vm.py"
sleep 1; kill -0 $HTTP || { echo "the seed server could not listen on $PORT" >&2; exit 1; }
$VM start prepdeb --base "$D/debian-dl/$IMG" --fresh --http "$PORT"
while [ -f "$D/prepdeb.pid" ]; do sleep 5; done   # the seed powers the guest off; qemu removes its pidfile when it exits
$VM start prepdeb --base "$D/debian-dl/$IMG" --http "$PORT"      # no --fresh: the same overlay, booted once more to check the seed
$VM wait prepdeb 600
$VM sh prepdeb 'test -e /root/seed-done && dpkg -l qemu-guest-agent openssh-server | grep ^ii && cat /etc/debian_version' || { echo 'the seed did not complete' >&2; exit 1; }
$VM sh prepdeb 'systemctl poweroff' || true
while [ -f "$D/prepdeb.pid" ]; do sleep 2; done
# the overlay's backing file is debian-dl/$IMG: flatten it so base-debian.qcow2 stands alone
LD_LIBRARY_PATH=$Q/usr/lib "$Q/usr/bin/qemu-img" convert -O qcow2 "$D/prepdeb.qcow2" "$D/base-debian.qcow2"
rm -f "$D/prepdeb.qcow2"
echo "base-debian.qcow2 ready (Debian $REL)"
