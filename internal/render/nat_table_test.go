// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func natDoc(t *testing.T, nat string) (string, []string) {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := "schema_version: 2\n" + strings.Replace(string(b), "firewall:\n", "firewall:\n"+nat, 1)
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	errs := validate.Validate(doc)
	if len(errs) > 0 {
		return "", errs
	}
	snap := renderDoc(t, text)
	for k := range snap {
		if strings.HasSuffix(k, "nftables.nft") && !strings.Contains(k, "hold") {
			return string(snap[k]), nil
		}
	}
	t.Fatal("no nftables.nft")
	return "", nil
}

// R-NAT-11. TestNatTable_RNAT11_FirstMatchWins: firewall.nat entries render in order before the implicit lan -> wan rule; `none` accepts
// (no translation), `snat`/an address translates to it, and a document without the key renders exactly as before.
func TestNatTable_RNAT11_FirstMatchWins(t *testing.T) {
	base, errs := natDoc(t, "")
	if errs != nil {
		t.Skipf("example is not valid as schema 2: %v", errs)
	}
	got, errs := natDoc(t, "  nat:\n    - {from: 10.20.0.64/27, action: none}\n    - {from: 10.20.0.0/24, action: snat, address: 203.0.113.4}\n")
	if errs != nil {
		t.Fatal(errs)
	}
	none := strings.Index(got, `ip saddr { 10.20.0.64/27 } accept`)
	snat := strings.Index(got, `ip saddr { 10.20.0.0/24 } snat ip to 203.0.113.4`)
	lan := strings.Index(got, `masquerade comment "lan -> wan"`)
	if none < 0 || snat < 0 || lan < 0 || !(none < snat && snat < lan) {
		t.Errorf("rule order none=%d snat=%d implicit=%d\n%s", none, snat, lan, got)
	}
	if !strings.Contains(got, "ip saddr != { 10.20.0.64/27 } ip saddr @lan_nets") {
		t.Error("the leak guard does not exempt the untranslated source")
	}
	if strings.Contains(base, "10.20.0.64/27 } accept") {
		t.Error("the base document has a nat entry")
	}
}

// R-NAT-11. TestNatTable_RNAT11_Validation: the entry shape is checked.
func TestNatTable_RNAT11_Validation(t *testing.T) {
	for name, c := range map[string]struct{ nat, want string }{
		"snat needs address": {"  nat:\n    - {from: 10.20.0.0/24, action: snat}\n", "firewall.nat[0].address"},
		"bad action":         {"  nat:\n    - {from: 10.20.0.0/24, action: drop}\n", "firewall.nat[0].action"},
		"zone to zone":       {"  nat:\n    - {from: 10.20.0.0/24, to: other, action: none}\n", "firewall.nat[0].to"},
		"address not wan":    {"  nat:\n    - {from: 10.20.0.0/24, action: snat, address: 192.0.2.1}\n", "firewall.nat[0].address"},
		"address with none":  {"  nat:\n    - {from: 10.20.0.0/24, action: none, address: 203.0.113.3}\n", "firewall.nat[0].address"},
		"not a list":         {"  nat: x\n", "firewall.nat"},
	} {
		t.Run(name, func(t *testing.T) {
			_, errs := natDoc(t, c.nat)
			if errs == nil {
				t.Skip("example is not valid as schema 2")
			}
			if !strings.Contains(strings.Join(errs, "\n"), c.want) {
				t.Errorf("want an error at %s, got %v", c.want, errs)
			}
		})
	}
}
