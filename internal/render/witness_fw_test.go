// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-SW-29 (contract ha-lease 9.13): a pair with ha.witness_lease accepts the witness's notice and hello (UDP 7947 from the witness's address) in the input chain; a pair without
// one renders no such rule, so every existing example and golden is unchanged.
func TestWitnessNoticeRule_RSW29_OnlyWithAWitness(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	cases := []struct {
		name, witness, want string
	}{
		{"none", "", ""},
		{"ipv4", "  witness_lease: {address: 192.168.17.50}\n", `ip saddr 192.168.17.50 udp dport 7947 accept comment "HA lease witness: notice and hello (R-SW-29)"`},
		{"ipv6", "  witness_lease: {address: 'fd00::50'}\n", `ip6 saddr fd00::50 udp dport 7947 accept comment "HA lease witness: notice and hello (R-SW-29)"`},
	}
	for _, c := range cases {
		yml := strings.Replace(base, "ha:\n  enabled: true\n", "ha:\n  enabled: true\n"+c.witness, 1)
		doc, err := config.Parse([]byte(yml))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, _ := fileText(Render(m), paths.NftFile)
		if c.want == "" {
			if strings.Contains(got, "witness") {
				t.Errorf("%s: a pair without a witness renders a witness rule", c.name)
			}
			continue
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: no %q in the ruleset", c.name, c.want)
		}
	}
}
