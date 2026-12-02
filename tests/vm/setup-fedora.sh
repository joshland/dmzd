#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# A Fedora guest for the local KVM bed (tests/vm/README.md), once per machine; run tests/vm/setup.sh first (it unpacks qemu). No root.
# The newest Fedora Cloud Base (Generic qcow2) is downloaded from dl.fedoraproject.org, its SHA256 is checked against the CHECKSUM file, and
# base-fedora.qcow2 is built from it: qemu-guest-agent and openssh-server installed and enabled, cloud-init and NetworkManager left as the image
# has them (that is what the rehearsal of tools/fedora-networkd-takeover.sh needs). Nothing else is added: no dmzd, no networkd.
#   DMZVM_FEDORA_REL=45   force a release (default: the highest release directory that has a Cloud image)
#   DMZVM_FEDORA_MIRROR   default https://dl.fedoraproject.org/pub/fedora/linux/releases
# Use the image: python3 tests/vm/vm.py start NAME --base ~/.local/dmzvm/base-fedora.qcow2 --fresh   (flow.py: DMZVM_BASE=base-fedora.qcow2)
# The CHECKSUM file is PGP-signed; this script checks the hash in it, not the signature (the file comes over the same https as the image).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
D=${DMZVM_DIR:-$HOME/.local/dmzvm}
Q=$HOME/.local/qemu
MIRROR=${DMZVM_FEDORA_MIRROR:-https://dl.fedoraproject.org/pub/fedora/linux/releases}
[ -x "$Q/usr/bin/qemu-system-x86_64" ] || { echo "no qemu in $Q: run tests/vm/setup.sh first" >&2; exit 1; }
mkdir -p "$D/seed-fedora" "$D/fedora-dl"
[ -f "$D/base-fedora.qcow2" ] && { echo "base-fedora.qcow2 exists (delete it to rebuild)"; exit 0; }

REL=${DMZVM_FEDORA_REL:-}
if [ -z "$REL" ]; then
  for r in $(curl -fsS "$MIRROR/" | grep -o 'href="[0-9][0-9]*/"' | tr -dc '0-9\n' | sort -rn); do
    if curl -fsS "$MIRROR/$r/Cloud/x86_64/images/" 2>/dev/null | grep -q 'Fedora-Cloud-Base-Generic-.*qcow2"'; then REL=$r; break; fi
  done
fi
[ -n "$REL" ] || { echo "no Fedora release with a Cloud image found at $MIRROR" >&2; exit 1; }
URL=$MIRROR/$REL/Cloud/x86_64/images
IMG=$(curl -fsS "$URL/" | grep -o 'Fedora-Cloud-Base-Generic-[^"]*\.qcow2' | sort -u | tail -1)
CHK=$(curl -fsS "$URL/" | grep -o 'Fedora-Cloud-[^"]*-CHECKSUM' | sort -u | tail -1)
echo "image: Fedora $REL, $IMG"
cd "$D/fedora-dl"
[ -f "$CHK" ] || curl -fsSLO "$URL/$CHK"
[ -f "$IMG" ] || curl -fsSLO "$URL/$IMG"
WANT=$(grep "^SHA256 ($IMG) = " "$CHK" | sed 's/.*= //')
[ -n "$WANT" ] || { echo "no SHA256 for $IMG in $CHK" >&2; exit 1; }
echo "$WANT  $IMG" | sha256sum -c -
cd "$D"

cat > "$D/seed-fedora/meta-data" <<'X'
instance-id: dmzvm-fedora-1
local-hostname: dmzvm-fed
X
cat > "$D/seed-fedora/user-data" <<'X'
#cloud-config
ssh_pwauth: false
runcmd:
  - [sh, -c, "dnf -y install qemu-guest-agent openssh-server && systemctl enable sshd qemu-guest-agent && sed -i '/^options/ s/$/ selinux=0/' /boot/loader/entries/*.conf && grep -q selinux=0 /boot/loader/entries/*.conf && echo 'seed ok' > /root/seed-done; sync; systemctl poweroff"]
X
: > "$D/seed-fedora/vendor-data"
python3 -m http.server 8765 --bind 127.0.0.1 --directory "$D/seed-fedora" > "$D/http-fedora.log" 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null' EXIT
VM="python3 $HERE/vm.py"
$VM start prepfed --base "$D/fedora-dl/$IMG" --fresh
# The image runs SELinux enforcing and its policy confines qemu-ga (virt_qemu_ga_t: no exec of rpm, ip, systemctl), so the guest agent is useless until
# SELinux is off. The rig-fedora nodes have it disabled (selinux=0 on the kernel command line; Fedora needs that, SELINUX=disabled in the config no
# longer switches it off). The seed edits the boot-loader entry and powers the guest off; the second boot has SELinux off.
# (a clean poweroff: the host never kills a guest with unwritten data; stopping through qemu loses a btrfs guest's last writes)
while [ -f "$D/prepfed.pid" ]; do sleep 5; done   # qemu removes its pidfile when it exits
$VM start prepfed --base "$D/fedora-dl/$IMG"   # no --fresh: the same overlay, now booted with selinux=0
$VM wait prepfed 600
$VM sh prepfed 'test -e /root/seed-done && rpm -q qemu-guest-agent openssh-server && cat /etc/fedora-release && getenforce' || { echo 'the seed did not complete' >&2; exit 1; }
$VM sh prepfed 'systemctl poweroff' || true
while [ -f "$D/prepfed.pid" ]; do sleep 2; done   # qemu removes its pidfile when it exits
# the overlay's backing file is fedora-dl/$IMG: flatten it so base-fedora.qcow2 stands alone
LD_LIBRARY_PATH=$Q/usr/lib "$Q/usr/bin/qemu-img" convert -O qcow2 "$D/prepfed.qcow2" "$D/base-fedora.qcow2"
rm -f "$D/prepfed.qcow2"
echo "base-fedora.qcow2 ready (Fedora $REL)"
