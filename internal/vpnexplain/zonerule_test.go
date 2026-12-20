// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExplain_RFW61_ZoneRuleFirst: a rule on a VPN zone decides before the tunnel's policy (R-FW-61), and explain names it; a flow the rule does
// not match is decided by the policy as before.
func TestExplain_RFW61_ZoneRuleFirst(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-vpn-policy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", "firewall:\n  rules:\n    - {id: r-vssh, interface: remote, action: block, proto: tcp, to: lan0, ports: 22}\n", 1) + "schema_version: 2\n"
	m := loadYAML(t, doc)
	src, err := FindSource(m, "alice")
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddr("10.20.0.50")
	res, err := Explain(m, src, Query{To: dst, Proto: "tcp", Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Format(); res.Decision.Allowed || !strings.Contains(out, "zone remote, rule r-vssh: block (before the tunnel policy, R-FW-61)") {
		t.Errorf("tcp/22:\n%s", out)
	}
	res, err = Explain(m, src, Query{To: dst, Proto: "tcp", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Format(); !res.Decision.Allowed || strings.Contains(out, "zone remote") {
		t.Errorf("tcp/80, decided by the policy:\n%s", out)
	}
	base := loadYAML(t, strings.Replace(doc, "  rules:\n    - {id: r-vssh, interface: remote, action: block, proto: tcp, to: lan0, ports: 22}\n", "", 1))
	bs, _ := FindSource(base, "alice")
	if res, _ := Explain(base, bs, Query{To: dst, Proto: "tcp", Port: 22}); !res.Decision.Allowed {
		t.Errorf("without the rule the policy allows tcp/22:\n%s", res.Format())
	}
}
