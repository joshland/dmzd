// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"fmt"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// NetplanSaved is where the takeover keeps the netplan files it moved aside, for the rollback to put back; a confirmed takeover keeps them there.
const NetplanSaved = "/var/lib/dmz/takeover-netplan"

// suppressNetplan is R-CLI-68 for netplan and cloud-init (Q-PKG-9; local KVM bed 2026-12-15, Debian 13 cloud image). Netplan is not a daemon: its systemd
// generator turns /etc/netplan/*.yaml into /run/systemd/network/10-netplan-*.network and .link files and /run/udev/rules.d/99-netplan-*.rules at every boot,
// and cloud-init writes the YAML again at every boot. The udev rule sets NAME= after dmzd's .link file, so after a reboot the WAN NIC kept its old name and
// its DHCP .network from netplan, and dmzd's WAN had no address. The takeover moves the YAML aside, turns cloud-init's network stage off and removes what
// the generator wrote for this boot; the apply's networkd reload follows. A box without netplan or cloud-init has nothing to do and prints nothing.
const suppressNetplan = `S=/var/lib/dmz/takeover-netplan
for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
  [ -e "$f" ] || continue
  mkdir -p "$S" && mv -f "$f" "$S/" && echo "moved $f aside to $S: netplan would configure and name the NICs beside dmzd"
done
if [ -d /etc/cloud/cloud.cfg.d ] && [ ! -e /etc/cloud/cloud.cfg.d/99-dmz-network.cfg ]; then
  printf '# Written by dmzctl host takeover: dmzd configures the network, not cloud-init (R-CLI-68).\nnetwork: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-dmz-network.cfg &&
    echo "turned off the network stage of cloud-init (/etc/cloud/cloud.cfg.d/99-dmz-network.cfg)"
fi
for f in /run/udev/rules.d/99-netplan-*.rules /run/systemd/network/10-netplan-*; do
  [ -e "$f" ] && rm -f "$f" && R=1
done
[ -n "$R" ] && udevadm control --reload 2>/dev/null
exit 0
`

// restoreNetplan is the rollback's half: cloud-init's network stage on again, the YAML back, and netplan's files for this boot written again before
// networkd reloads. Placed right after dmzd's networkd files are removed (assembleRollbackScriptFor).
const restoreNetplan = `rm -f /etc/cloud/cloud.cfg.d/99-dmz-network.cfg
if [ -d /var/lib/dmz/takeover-netplan ]; then
  mkdir -p /etc/netplan
  for f in /var/lib/dmz/takeover-netplan/*; do [ -e "$f" ] && mv -f "$f" /etc/netplan/; done
  rmdir /var/lib/dmz/takeover-netplan 2>/dev/null
  command -v netplan >/dev/null 2>&1 && netplan generate
  udevadm control --reload 2>/dev/null
fi
`

// stepNetplan runs suppressNetplan and prints what it did. A failure names itself and takes the F2 path like any other suppression step.
func stepNetplan(c *cli.Ctx, failed *string) bool {
	r := c.ExecRaw(30*time.Second, apply.Cmd{Shell: suppressNetplan})
	for _, l := range strings.Split(strings.TrimSpace(r.Stdout), "\n") {
		if l != "" {
			c.Println(l)
		}
	}
	if r.Err != nil {
		fmt.Fprintf(c.Stderr, "suppressing netplan failed: %v\n", r.Err)
		*failed = "suppressing netplan"
		return false
	}
	return true
}
