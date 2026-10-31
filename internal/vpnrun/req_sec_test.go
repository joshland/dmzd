// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"strings"
	"testing"
)

func ranCmds(f *fakeEnv) []string {
	var out []string
	for _, c := range f.cmds {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

func indexOf(cmds []string, prefix string) int {
	for i, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// R-SEC-6. TestSEC_RSEC6_RulesetBeforeLinksForwardingLast: a namespace loads its ruleset before its veth and tunnels exist and switches forwarding on last.
func TestSEC_RSEC6_RulesetBeforeLinksForwardingLast(t *testing.T) {
	f := newFake()
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(string) {}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	cmds := ranCmds(f)
	order := []string{"ip netns exec hq nft -f", "ip link add vh-hq type veth", "ip link add wg-hq type wireguard", "ip -n hq route replace default", "ip netns exec hq sysctl -qw net.ipv4.ip_forward=1"}
	prev := -1
	for _, o := range order {
		i := indexOf(cmds, o)
		if i < 0 {
			t.Fatalf("%q was not run: %q", o, cmds)
		}
		if i < prev {
			t.Errorf("%q ran before an earlier step (position %d < %d): %q", o, i, prev, cmds)
		}
		prev = i
	}
	if last := cmds[len(cmds)-1]; !strings.Contains(last, "ip_forward=1") {
		t.Errorf("forwarding is not the last command: %q", last)
	}
}

// R-SEC-6. TestSEC_RSEC6_FailedRulesetLoad: a ruleset that does not load leaves a namespace with no veth, no tunnel and no forwarding.
func TestSEC_RSEC6_FailedRulesetLoad(t *testing.T) {
	f := newFake()
	f.failOn = "ip netns exec hq nft"
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(string) {}); rc == 0 {
		t.Fatal("up succeeded although the ruleset did not load")
	}
	cmds := ranCmds(f)
	for _, bad := range []string{"ip link add", "sysctl", "wg syncconf"} {
		if i := indexOf(cmds, bad); i >= 0 {
			t.Errorf("%q ran after the failed ruleset load: %q", bad, cmds)
		}
	}
}
