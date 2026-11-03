// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// performance.tunnel_counters (dmzd only, off by default): one named counter per tunnel and direction, on the forward path before the established
// accept, so every packet of a tunnel is counted (the VPN policy's rule counters see only connection setup). Off, the ruleset is the formula's.
func TestTunnelCounters_RAccounting(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		extra string
		want  bool
	}{
		{"off by default", "", false},
		{"on", "performance:\n  tunnel_counters: true\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse(append(append([]byte{}, b...), []byte("\n"+tc.extra)...))
			if err != nil {
				t.Fatal(err)
			}
			if errs := validate.Validate(doc); len(errs) > 0 {
				t.Fatal(errs)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			out := buildFirewall(m)
			has := strings.Contains(out, "counter tun_") && strings.Contains(out, "accounting: ")
			if has != tc.want {
				t.Fatalf("tunnel counters in the ruleset: %v, want %v", has, tc.want)
			}
			if !tc.want {
				return
			}
			for _, ns := range m.Namespaces {
				for _, tun := range ns.Tunnels {
					for _, dir := range []string{"out", "in"} {
						name := tunnelCounter(tun.Name, dir)
						if !strings.Contains(out, "counter "+name+" {") {
							t.Errorf("no declaration of %s", name)
						}
						if strings.Count(out, "counter name \""+name+"\"") != 1 {
							t.Errorf("%s must be used exactly once on the forward path", name)
						}
					}
				}
			}
		})
	}
}
