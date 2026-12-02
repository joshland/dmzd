// SPDX-License-Identifier: GPL-2.0-only

package helpcmd

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha" // registers `dmzctl ha ...` so the named commands can be checked
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// R-CLI-97: the shared-ha block of the console message: role, witness, whether failover is allowed, and the emergency commands; at most five lines of 80 columns; every command named is real.
func TestHABlock_RCLI97_RoleFailoverAndEmergencyCommands(t *testing.T) {
	cases := []struct {
		name string
		g    *GuardStatus
		want []string
	}{
		{"the guard cannot be read", nil, []string{"HA: status unavailable (dmzctl ha status)", "dmzctl ha takeover --force"}},
		{"active, no witness", &GuardStatus{VRRP: "MASTER"}, []string{"this node is ACTIVE (holds the WAN); witness: absent", "failover: allowed"}},
		{"standby held by the guard, no witness", &GuardStatus{VRRP: "BACKUP", Hold: true, Reason: "syncing"}, []string{"STANDBY (held); witness: absent", "failover: blocked (syncing)"}},
		{"standby, witness unreachable", &GuardStatus{VRRP: "BACKUP", Hold: true, Witness: &lease.StatusDoc{State: lease.ViewUnreachable, Failover: lease.Failover{Reason: "witness unreachable"}}},
			[]string{"STANDBY (held); witness: unreachable", "failover: blocked (witness unreachable)"}},
		{"active, witness faulted", &GuardStatus{VRRP: "MASTER", Witness: &lease.StatusDoc{State: lease.ViewFaulted, Cause: "shutdown-planned", Failover: lease.Failover{Allowed: true}}},
			[]string{"ACTIVE (holds the WAN); witness: faulted (shutdown-planned)", "failover: allowed"}},
		{"standby, witness operational, peer heard", &GuardStatus{VRRP: "BACKUP", Witness: &lease.StatusDoc{State: lease.ViewOperational, Failover: lease.Failover{Reason: "peer is heard"}}},
			[]string{"STANDBY; witness: operational", "failover: blocked (peer is heard)"}},
	}
	root := cli.Root("dmzctl")
	for _, c := range cases {
		out := HABlock(c.g)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: lacks %q:\n%s", c.name, w, out)
			}
		}
		lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
		if len(lines) > 5 {
			t.Errorf("%s: %d lines, at most 5", c.name, len(lines))
		}
		for _, l := range lines {
			if len(l) > 80 {
				t.Errorf("%s: a line of %d columns: %q", c.name, len(l), l)
			}
		}
		for _, words := range namedCommands(out) {
			if depth, _ := resolve(root, words); depth == 0 {
				t.Errorf("%s: %q is not a dmzctl command", c.name, strings.Join(words, " "))
			}
		}
	}
}
