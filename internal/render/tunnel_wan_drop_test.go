// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func forwardChain(t *testing.T, ruleset string) string {
	t.Helper()
	i := strings.Index(ruleset, "    chain forward {\n")
	if i < 0 {
		t.Fatalf("no forward chain:\n%s", ruleset)
	}
	j := strings.Index(ruleset[i:], "\n    }\n")
	return ruleset[i : i+j]
}

// R-FW-45 (Q-FW-19, report-99 step 3). TestForward_RFW45_TunnelNetworkNeverLeavesThroughTheWan: for every tunnel the forward chain drops and counts
// what would leave through the wan group towards the tunnel's networks (its src_ set, and src6_ when it has IPv6 networks), after `ct state invalid
// drop` and before `ct state established,related accept`, so neither a new entry nor an established one is ever sent out of the WAN (and masqueraded)
// while the namespace's route is missing. Without a tunnel there is no such rule.
func TestForward_RFW45_TunnelNetworkNeverLeavesThroughTheWan(t *testing.T) {
	rule := func(fam, set, tunnel string) string {
		return `oifname "wan0" ` + fam + ` daddr @` + set + ` counter name tunnel_leak drop comment "R-FW-45: tunnel ` + tunnel + ` never through the wan"`
	}
	for _, tc := range []struct {
		example string
		want    []string
	}{
		{"gateway-ha-vpn", []string{rule("ip", "src_wgr0", "wgr0"), rule("ip", "src_branch1", "branch1")}},
		{"gateway-vpn-policy", nil}, // filled below from the model: every tunnel of the example
		{"gateway-standalone", nil},
	} {
		t.Run(tc.example, func(t *testing.T) {
			m := renderExampleModel(t, tc.example)
			want := tc.want
			if tc.example == "gateway-vpn-policy" {
				for _, tu := range m.Tunnels() {
					want = append(want, rule("ip", "src_"+fwIdent(tu.Name), tu.Name))
				}
				if len(want) == 0 {
					t.Fatal("the example has tunnels")
				}
			}
			fwd := forwardChain(t, buildFirewall(m))
			est := strings.Index(fwd, "ct state established,related accept")
			inv := strings.Index(fwd, "ct state invalid drop")
			for _, w := range want {
				k := strings.Index(fwd, w)
				if k < 0 {
					t.Errorf("forward chain lacks %q:\n%s", w, fwd)
					continue
				}
				if !(inv < k && k < est) {
					t.Errorf("%q must come after the invalid drop and before the established accept:\n%s", w, fwd)
				}
			}
			full := buildFirewall(m)
			if (len(m.Tunnels()) > 0) != strings.Contains(full, "    counter tunnel_leak {\n    }") {
				t.Errorf("the named counter tunnel_leak is declared exactly when there is a tunnel")
			}
			if len(m.Tunnels()) == 0 && strings.Contains(fwd, "R-FW-45") {
				t.Errorf("no tunnel, no drop:\n%s", fwd)
			}
		})
	}
	t.Run("ipv6 networks", func(t *testing.T) {
		m := v6netsModel(t, "remote_prefixes: [192.168.60.0/24]", "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]")
		fwd := forwardChain(t, buildFirewall(m))
		v6 := 0
		for _, tu := range m.Tunnels() {
			r4 := `oifname "` + m.Wan.Name + `" ip daddr @src_` + fwIdent(tu.Name) + ` counter name tunnel_leak drop`
			r6 := `oifname "` + m.Wan.Name + `" ip6 daddr @src6_` + fwIdent(tu.Name) + ` counter name tunnel_leak drop`
			if has := len(model.Nets4(tu.Networks())) > 0; has != strings.Contains(fwd, r4) {
				t.Errorf("tunnel %s: IPv4 networks %v, rule %q present %v:\n%s", tu.Name, has, r4, !has, fwd)
			}
			has6 := len(model.Nets6(tu.Networks())) > 0
			if has6 != strings.Contains(fwd, r6) {
				t.Errorf("tunnel %s: IPv6 networks %v, rule %q present %v:\n%s", tu.Name, has6, r6, !has6, fwd)
			}
			if has6 {
				v6++
			}
		}
		if v6 == 0 {
			t.Fatal("the fixture has a tunnel with IPv6 networks")
		}
	})
}
