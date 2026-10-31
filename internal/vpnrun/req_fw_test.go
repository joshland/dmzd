// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"strings"
	"testing"
)

// R-FW-37: the namespace ruleset is loaded right after the namespace exists and before the veth and tunnels, forwarding is enabled last,
// and a failure leaves a namespace that forwards nothing.
func TestUp_RFW37_RulesetBeforeVethForwardingLast(t *testing.T) {
	f := newFake()
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(string) {}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	idx := func(sub string) int {
		for i, c := range f.cmds {
			if strings.Contains(strings.Join(c, " "), sub) {
				return i
			}
		}
		return -1
	}
	add, load, veth, tun, fwd := idx("netns add hq"), idx("netns exec hq nft -f /etc/dmz/vpn/hq.nft"), idx("link add vh-hq type veth"), idx("link add wg-hq type wireguard"), idx("ip_forward=1")
	if add < 0 || load < 0 || veth < 0 || tun < 0 || fwd < 0 {
		t.Fatalf("missing steps: add %d load %d veth %d tunnel %d forward %d", add, load, veth, tun, fwd)
	}
	if !(add < load && load < veth && veth < tun) {
		t.Errorf("order: add %d, ruleset %d, veth %d, tunnel %d", add, load, veth, tun)
	}
	if fwd != len(f.cmds)-1 {
		t.Errorf("forwarding is command %d of %d, not the last", fwd, len(f.cmds))
	}
}

func TestUp_RFW37_FailedRulesetForwardsNothing(t *testing.T) {
	f := newFake()
	f.failOn = "ip netns exec hq nft -f"
	var errs strings.Builder
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(s string) { errs.WriteString(s) }); rc == 0 {
		t.Fatal("up succeeded although the ruleset did not load")
	}
	for _, c := range f.cmds {
		j := strings.Join(c, " ")
		if strings.Contains(j, "ip_forward=1") || strings.Contains(j, "type veth") || strings.Contains(j, "type wireguard") {
			t.Errorf("ran %q after the failed ruleset load", j)
		}
	}
}
