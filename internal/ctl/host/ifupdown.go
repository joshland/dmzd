// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// R-CLI-68 (Q-PKG-9, local KVM bed 2026-12-15, the rig-deb setup: ifupdown with dhcpcd on the management link). ifupdown's units are disabled, never
// stopped (a stop runs ifdown, which releases the lease and removes the addresses). Two things remain:
//   - a link that keeps its name keeps ifupdown's DHCP client (dhcpcd or dhclient, in the cgroup of networking.service or ifup@IF.service) beside
//     networkd's: after the apply the takeover kills those processes with SIGKILL, which neither releases the lease nor removes an address;
//   - a link that is renamed stops its ifup@IF.service (the device it binds to is gone), and on the bed the rollback then left the link with no address
//     and no DHCP client: the rollback restarts every ifupdown unit that was active before the takeover, after the network manager step and before
//     the addresses are checked.

// ifupdownActive lists the ifupdown units that are active now.
func ifupdownActive(c *cli.Ctx) []string {
	out := c.ExecRaw(10*time.Second, applyCmd("systemctl", "list-units", "--type=service", "--state=active", "--plain", "--no-legend", "--no-pager",
		"networking.service", "ifup@*.service")).Stdout
	var us []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && (f[0] == "networking.service" || strings.HasPrefix(f[0], "ifup@")) {
			us = append(us, f[0])
		}
	}
	return us
}

// stopIfupdownClients is the first half: the DHCP clients of the ifupdown units still active after the apply. A unit with no process left (a static
// interface) is untouched. Never fails the takeover: a client that survives is a note.
func stopIfupdownClients(c *cli.Ctx) {
	for _, u := range ifupdownActive(c) {
		pids := strings.Fields(c.ExecRaw(10*time.Second, applyCmd("systemctl", "show", "-P", "ControlGroup", u)).Stdout)
		if len(pids) == 0 {
			continue
		}
		procs := c.ExecRaw(10*time.Second, applyCmd("sh", "-c", `cat "/sys/fs/cgroup$0/cgroup.procs" 2>/dev/null`, pids[0])).Stdout
		if strings.TrimSpace(procs) == "" {
			continue
		}
		if r := c.ExecRaw(10*time.Second, applyCmd("systemctl", "kill", "--signal=SIGKILL", "--kill-whom=all", u)); r.Err != nil {
			c.Printf("note: the DHCP client of %s still runs beside systemd-networkd (%v)\n", u, r.Err)
			continue
		}
		c.Printf("stopped the DHCP client of %s without a release: systemd-networkd holds the lease now\n", u)
	}
}

// restoreIfupdown is the second half, in the rollback script.
const restoreIfupdown = `if [ -s /var/lib/dmz/takeover-before/ifupdown.units ]; then
  while read -r U; do
    [ -n "$U" ] && timeout 90 systemctl restart "$U" 2>/dev/null
  done < /var/lib/dmz/takeover-before/ifupdown.units
  logger -t dmzctl "host takeover: ifupdown configures its interfaces again (the units that ran before were restarted)"
fi
`

// stopIfupdownClientsOK runs stopIfupdownClients inside the takeover's step chain.
func stopIfupdownClientsOK(c *cli.Ctx) bool { stopIfupdownClients(c); return true }
