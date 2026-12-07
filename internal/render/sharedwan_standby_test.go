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

// TestSharedWAN_RSW35_StandbyReplyIsNotSpoofed is report-112: the standby's own traffic leaves through the active node (R-SW-35), and the replies come back on the
// LAN NIC with the internet's addresses. The antispoof rule dropped every one of them (rig run 1386: its counter went 0 to 8 for eight echoes that the active node
// had forwarded and answered), and the kernel's reverse-path check would do the same where no routing daemon puts a route in the main table: the reverse lookup
// of the reply's source ends in the blackhole of table 2001. So: a reply, addressed to the node's own LAN address, is no spoof (raw antispoof leaves it to a
// second chain after conntrack, which drops only a NEW flow), and a rule `from <own LAN address> lookup 2000` gives the reverse lookup the road back through
// the VIP. A forwarded packet never matches it (its source is a client's), so Q-HA-44's loop stays closed.
func TestSharedWAN_RSW35_StandbyReplyIsNotSpoofed(t *testing.T) {
	for _, tc := range []struct{ ex, own string }{
		{"gateway-ha-shared-wan", "10.20.0.2"},
		{"gateway-ha-shared-wan-secondary", "10.20.0.3"},
		{"gateway-ha-shared-wan-lab", "10.20.0.2"},
	} {
		out := Render(renderExampleModel(t, tc.ex))
		nft := out.File("/etc/dmz/nftables.nft").Content
		raw := nft[strings.Index(nft, "chain antispoof {"):]
		raw = raw[:strings.Index(raw, "\n    }")]
		if !strings.Contains(raw, "ip daddr != "+tc.own+" counter drop") {
			t.Errorf("%s: antispoof drops a reply to the node's own address %s:\n%s", tc.ex, tc.own, raw)
		}
		late := nft[strings.Index(nft, "chain antispoof_new {"):]
		late = late[:strings.Index(late, "\n    }")]
		if !strings.Contains(late, "ct state new") || !strings.Contains(late, "ip daddr "+tc.own) || !strings.Contains(late, "priority mangle") {
			t.Errorf("%s: no after-conntrack chain that drops a NEW flow with a foreign source to %s:\n%s", tc.ex, tc.own, late)
		}
		wan := out.File("/usr/lib/dmz/ha/wan.sh").Content
		if want := "rule add from " + tc.own + " lookup 2000 pref 32769"; !strings.Contains(wan, want) {
			t.Errorf("%s: wan.sh lacks %q:\n%s", tc.ex, want, wan)
		}
	}
	// a static-VIP pair has a WAN on both nodes and no standby route: its antispoof is as before
	if nft := Render(renderExampleModel(t, "gateway-ha-vpn")).File("/etc/dmz/nftables.nft").Content; strings.Contains(nft, "antispoof_new") || strings.Contains(nft, "ip daddr != 10.20.0.2 counter drop") {
		t.Errorf("gateway-ha-vpn: a pair with a WAN on both nodes must keep the plain antispoof rule")
	}
}
