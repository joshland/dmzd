// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-CFG-54 (Q-HA-30): ha.vip.zones is in the model, zone name to its VIPs in the order written; absent, it is empty.
func TestHAZones_RCFG54_ParsedIntoTheModel(t *testing.T) {
	b, err := os.ReadFile("../../reference/golden_errors/multi-ha.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := "schema_version: 2\n" + strings.Replace(string(b), "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n", "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n", 1)
	with := strings.Replace(base, "  vip: {lan: 10.10.0.254/24, wan: 203.0.113.10/24}\n", "  vip:\n    lan: 10.10.0.254/24\n    wan: 203.0.113.10/24\n    zones:\n      lan5: [10.11.0.254/24, 10.11.0.253/24]\n", 1)
	for name, tc := range map[string]struct {
		text string
		want []string
	}{
		"two VIPs":                     {with, []string{"10.11.0.254/24", "10.11.0.253/24"}},
		"none given (a one-zone pair)": {"@../../reference/examples/gateway-ha-vpn.yml", nil},
	} {
		t.Run(name, func(t *testing.T) {
			text := tc.text
			if strings.HasPrefix(text, "@") {
				b, err := os.ReadFile(text[1:])
				if err != nil {
					t.Fatal(err)
				}
				text = string(b)
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, v := range m.Ha.VipZones["lan5"] {
				got = append(got, v.String())
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("VipZones[lan5] = %v, want %v", got, tc.want)
			}
			if _, ok := m.Ha.VipZones["lan0"]; ok {
				t.Error("the first zone's VIP is ha.vip.lan, not in VipZones")
			}
		})
	}
}
