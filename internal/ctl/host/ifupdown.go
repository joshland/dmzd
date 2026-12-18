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

// restoreIfupdown is the second half, in the rollback script. networking.service comes first, whatever the order of the record: its stop runs ifdown
// on every interface that is up and its start raises only the `auto` ones, so restarted after an ifup@IF it leaves an allow-hotplug IF down (bed and
// rig-deb-a, 2026-12-16: the WAN DOWN, the node unreachable). Each ifup@IF then starts from an interface without global addresses: ifup refuses an
// address that is already there ("Address already assigned"), and the takeover's own address on IF is that address; the flush comes before
// networking.service, whose start can raise IF itself. ifup@IF is not a oneshot: the script waits for its ifup to end before the live restore
// (R-CLI-64), which would otherwise add the address first (bed, 2026-12-16). The interfaces are the recorded ifup@IF units and every interface
// ifupdown's own configuration raises (`ifquery --list`, allow-hotplug and auto): a unit that had failed before the takeover is not in the record,
// and its interface is ifupdown's all the same (bed: a record of networking.service alone after an earlier failed rollback).
const restoreIfupdown = `F=/var/lib/dmz/takeover-before/ifupdown.units
if [ -s "$F" ]; then
  HP=$( { grep -x 'ifup@.*\.service' "$F" | sed 's/^ifup@//; s/\.service$//'; ifquery --list --allow=hotplug 2>/dev/null; } | grep -vx lo | sort -u)
  AU=$(ifquery --list --allow=auto 2>/dev/null | grep -vx lo)
  for IF in $HP $AU; do
    ip addr flush dev "$IF" scope global 2>/dev/null; ip link set dev "$IF" up 2>/dev/null
  done
  grep -qx networking.service "$F" && timeout 90 systemctl restart networking.service 2>/dev/null
  for IF in $HP; do
    [ -e "/sys/class/net/$IF" ] || [ -n "$DMZ_TEST" ] || continue
    timeout 90 systemctl restart "ifup@$IF.service" 2>/dev/null
    i=0; while [ "$(systemctl show -P SubState "ifup@$IF.service" 2>/dev/null)" = running ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
  done
  logger -t dmzctl "host takeover: ifupdown configures its interfaces again (the units that ran before were restarted)"
fi
`

// stopIfupdownClientsOK runs stopIfupdownClients inside the takeover's step chain.
func stopIfupdownClientsOK(c *cli.Ctx) bool { stopIfupdownClients(c); return true }
