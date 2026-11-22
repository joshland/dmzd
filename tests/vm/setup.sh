#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The local KVM test bed, once per machine (tests/vm/README.md). No root: qemu is unpacked into ~/.local/qemu from the Arch packages, the Arch cloud
# image is checked against its SHA256, and base.qcow2 is built from it with dmzd-all from the dmzd-testing registry, the runbook's install step.
# Needs: an Arch host (pacman -Sp for the package URLs), /dev/kvm readable and writable, curl, bsdtar, python3, about 3 GB in $DMZVM_DIR.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
D=${DMZVM_DIR:-$HOME/.local/dmzvm}
Q=$HOME/.local/qemu
MIRROR=${DMZVM_MIRROR:-https://fastly.mirror.pkgbuild.com}
mkdir -p "$D/seed" "$Q/pkgs"

if [ ! -x "$Q/usr/bin/qemu-system-x86_64" ]; then
  echo "qemu: unpacking the Arch packages into $Q"
  ( cd "$Q/pkgs"
    pacman -Sp --print-format '%l' qemu-system-x86 qemu-img qemu-common qemu-system-x86-firmware capstone fuse3 libaio libslirp ndctl rdma-core \
      vde2 dtc seabios edk2-ovmf libcbor | grep '^http' | sort -u | while read -r u; do curl -fsSLO "$u"; done )
  for f in "$Q"/pkgs/*.pkg.tar.zst; do bsdtar -xf "$f" -C "$Q" --exclude '.*'; done
fi
LD_LIBRARY_PATH=$Q/usr/lib "$Q/usr/bin/qemu-system-x86_64" --version | head -1

IMG=Arch-Linux-x86_64-cloudimg.qcow2
if [ ! -f "$D/$IMG" ]; then
  echo "image: downloading $IMG"
  ( cd "$D" && curl -fsSLO "$MIRROR/images/latest/$IMG" && curl -fsSLO "$MIRROR/images/latest/$IMG.SHA256" && sha256sum -c "$IMG.SHA256" )
fi
[ -f "$D/base.qcow2" ] && { echo "base.qcow2 exists (delete it to rebuild)"; exit 0; }

# cloud-init (NoCloud over HTTP from the host, 10.0.2.2 in the guest): the guest agent, ssh, nftables
cat > "$D/seed/meta-data" <<'X'
instance-id: dmzvm-1
local-hostname: dmzvm
X
cat > "$D/seed/user-data" <<'X'
#cloud-config
ssh_pwauth: false
runcmd:
  - [sh, -c, "pacman-key --init && pacman-key --populate archlinux && pacman -Sy --noconfirm --needed archlinux-keyring && pacman -S --noconfirm --needed qemu-guest-agent openssh nftables && systemctl start qemu-guest-agent; touch /root/seed-done"]
X
: > "$D/seed/vendor-data"
python3 -m http.server 8765 --bind 127.0.0.1 --directory "$D/seed" > "$D/http.log" 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null' EXIT
VM="python3 $HERE/vm.py"
$VM start prep --base "$D/$IMG" --fresh
$VM wait prep 900
until $VM sh prep 'test -e /root/seed-done' 2>/dev/null; do sleep 5; done
# the runbook's step 1, then a box as an admin leaves it: cloud-init off, a plain networkd file for the WAN (DHCP), sshd enabled
$VM sh prep --timeout 900 'curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | pacman-key --add - &&
  pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9 &&
  printf "\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n" >> /etc/pacman.conf &&
  pacman -Sy --noconfirm dmzd-all >/dev/null && pacman -Q dmzd-all &&
  touch /etc/cloud/cloud-init.disabled && mv /etc/systemd/network/10-cloud-init-eth0.network /etc/systemd/network/20-wan.network &&
  systemctl enable sshd qemu-guest-agent && sync'
$VM stop prep
sleep 3
mv "$D/prep.qcow2" "$D/base.qcow2"
echo "base.qcow2 ready"
