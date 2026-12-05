// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-SW-35, R-SW-48 (Q-HA-4, Q-HA-44): a schema 2 shared-WAN node has a default route through the LAN VIP while standby, for its OWN traffic only (a policy rule
// on locally originated packets), and a blackhole default in the main table for everything it would forward. The MASTER pivot removes the standby route before
// the shared WAN comes up and leaves the blackhole: the WAN's own default (a lower metric) wins when it exists.
func TestSharedWAN_RSW35_QHA44_StandbyRouteIsForTheNodesOwnTraffic(t *testing.T) {
	for _, f := range []string{"node-a-he.yml", "node-b-he.yml"} {
		wan := Render(sharedTunnelModel(t, f)).File("/usr/lib/dmz/ha/wan.sh")
		if wan == nil {
			t.Fatalf("%s: no wan.sh", f)
		}
		c := wan.Content
		viaTable := "default via 10.20.0.1 dev "
		add := strings.Index(c, "route replace "+viaTable)
		del := strings.Index(c, "ip route del "+viaTable)
		if add < 0 || del < 0 {
			t.Fatalf("%s: wan.sh lacks the standby route (add %d, del %d):\n%s", f, add, del, c)
		}
		for _, l := range strings.Split(c, "\n") {
			if strings.Contains(l, "default via 10.20.0.1") && !strings.Contains(l, " table 2000") {
				t.Errorf("%s: the standby route must live in table 2000, never in the main table (it forwards a client's packets between the nodes, Q-HA-44): %q", f, l)
			}
		}
		if up, down := strings.Index(c, "\nup() {"), strings.Index(c, "\ndown() {"); !(up < del && del < strings.Index(c[up:], "ip link add")+up && down < add) {
			t.Errorf("%s: the route must be removed at the start of up() before the shared WAN is created, and added in down(); up %d del %d down %d add %d", f, up, del, down, add)
		}
		if !strings.Contains(c, "BACKUP|FAULT)") {
			t.Errorf("%s: only BACKUP and FAULT add the standby route, not STOP:\n%s", f, c)
		}
		// the policy rules sit after the main table (32766): the node's own packets take table 2000, everything else the blackhole table
		for _, want := range []string{"rule add iif lo lookup 2000 pref 32770", "rule add lookup 2001 pref 32771"} {
			if !strings.Contains(c, want) {
				t.Errorf("%s: wan.sh lacks the policy rule %q", f, want)
			}
		}
	}
}

// R-SW-48 (Q-HA-44, report-84): transit traffic on a node without a WAN is dropped silently by a blackhole default in table 2001, the last table every packet
// consults (no ICMP to the client, no conntrack entry without NAT); added by the BACKUP and FAULT pivots in one ip call, never removed by the MASTER one: the WAN's
// own default is in the main table, which comes first. It is not in the main table, where it would also catch the node's own packets.
func TestSharedWAN_RSW48_QHA44_TransitWithoutAWANIsBlackholed(t *testing.T) {
	for _, f := range []string{"node-a-he.yml", "node-b-he.yml"} {
		c := Render(sharedTunnelModel(t, f)).File("/usr/lib/dmz/ha/wan.sh").Content
		if !strings.Contains(c, "route replace blackhole default table 2001") {
			t.Errorf("%s: wan.sh lacks the blackhole default in table 2001:\n%s", f, c)
		}
		if strings.Contains(c, "route del blackhole") || strings.Contains(c, "rule del pref 32771\n    ") {
			t.Errorf("%s: the MASTER pivot must leave the blackhole", f)
		}
		for _, l := range strings.Split(c, "\n") {
			if strings.Contains(l, "blackhole default") && !strings.Contains(l, "table 2001") {
				t.Errorf("%s: a blackhole default outside table 2001 would also catch the node's own packets: %q", f, l)
			}
		}
		down := strings.Index(c, "\ndown() {")
		if bh, dh := strings.Index(c, "route replace blackhole default table 2001"), strings.Index(c, "$DHCPCD -x $WAN"); !(down < bh && bh < dh) {
			t.Errorf("%s: the blackhole must be in place before the WAN goes (down %d, blackhole %d, dhcpcd -x %d)", f, down, bh, dh)
		}
		if SharedWanOwnRulePref <= 32766 || SharedWanBlackholeRulePref <= SharedWanOwnRulePref {
			t.Errorf("the rules must sit after the main table (32766) with the node's own rule first: %d, %d", SharedWanOwnRulePref, SharedWanBlackholeRulePref)
		}
	}
}
